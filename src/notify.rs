//! Where messages go. The owner sets up each place with an account of their own; AppGlue only sends to it.
//!
//! An address or token here is a secret: no error, page or log may repeat it.
use std::collections::BTreeMap;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::store::Event;
use crate::util::{self, Problem, Res, address, chars, cut, fail, has_controls, rx};

/// Which messages a place can get, and what each is called on the page.
pub const WANTS: [(&str, &str); 4] =
    [("urgent", "Flaws to fix now"), ("soon", "Flaws to fix soon"), ("trouble", "Trouble with scans, checks or copies"), ("week", "Weekly summary")];
/// The kinds of places, and what each is called.
pub const KINDS: [(&str, &str); 6] =
    [("homeassistant", "Home Assistant"), ("discord", "Discord"), ("slack", "Slack"), ("telegram", "Telegram"), ("ntfy", "ntfy"), ("webhook", "Another webhook")];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Setup {
    HomeAssistant { url: String },
    Discord { url: String },
    Slack { url: String },
    Telegram { token: String, chat: String, topic: String, #[serde(default)] called: String },
    Ntfy { server: String, topic: String, token: String },
    Webhook { url: String, header: String, value: String, body: String },
}

/// What a place has already been told, so that nothing is sent twice.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Told {
    /// Flaw to its highest level so far and the day it was last seen. None until the first message.
    pub alerted: Option<BTreeMap<String, (u8, String)>>,
    /// Computer to the scan date that was reported as too old.
    pub stale: IndexMap<String, String>,
    pub unchecked: String,
    pub sync: Vec<String>,
    pub week: Option<String>,
    /// Failed sends in a row, and when to try again.
    pub fails: u32,
    pub again: String,
}

#[derive(Debug, Clone)]
pub struct Channel {
    pub id: i64,
    pub name: String,
    pub active: bool,
    pub wants: Vec<String>,
    pub setup: Setup,
    pub told: Told,
    pub sent: Option<Event>,
    pub error: Option<Event>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Message {
    /// flaw, trouble, summary or test
    pub kind: &'static str,
    pub title: String,
    pub text: String,
    pub urgent: bool,
    pub link: String,
}

/// One request to make.
#[derive(Debug, PartialEq)]
pub struct Request {
    pub url: String,
    pub header: Option<(String, String)>,
    pub body: Value,
}

fn web_address(url: &str, what: &str) -> Res<String> {
    let url = url.trim();
    if !rx!(r#"^https?://[A-Za-z0-9\[][^\s"<>\\]{1,1000}\z"#).is_match(url) {
        return fail(format!("{what} must start with http:// or https://."));
    }
    Ok(url.into())
}

/// An address that only makes sense on the service's own servers.
fn service(url: &str, hosts: &[&str], path: &str, help: &str) -> Res<String> {
    let at = address(url.trim());
    if at.scheme != "https" || at.port.is_some() || url.contains('@') || !hosts.contains(&at.host.as_str()) || !at.path.starts_with(path) {
        return fail(help);
    }
    web_address(url, "The address")
}

impl Setup {
    pub fn kind(&self) -> &'static str {
        match self {
            Setup::HomeAssistant { .. } => "homeassistant",
            Setup::Discord { .. } => "discord",
            Setup::Slack { .. } => "slack",
            Setup::Telegram { .. } => "telegram",
            Setup::Ntfy { .. } => "ntfy",
            Setup::Webhook { .. } => "webhook",
        }
    }

    pub fn label(&self) -> &'static str {
        KINDS.iter().find(|k| k.0 == self.kind()).map_or("", |k| k.1)
    }

    /// Read a form. A secret left empty keeps the old one, because the page never shows it.
    pub fn read(kind: &str, field: &dyn Fn(&str) -> String, old: Option<&Setup>) -> Res<Setup> {
        let old = old.filter(|o| o.kind() == kind);
        let kept = |name: &str, was: Option<&String>| {
            let new = field(name).trim().to_string();
            if new.is_empty() { was.cloned().unwrap_or_default() } else { new }
        };
        let old_url = match old {
            Some(Setup::HomeAssistant { url } | Setup::Discord { url } | Setup::Slack { url } | Setup::Webhook { url, .. }) => Some(url),
            _ => None,
        };
        let url = kept("url", old_url);
        let discord = ["discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"];
        Ok(match kind {
            "homeassistant" => {
                let url = web_address(&url, "The webhook address")?;
                if !address(&url).path.contains("/api/webhook/") {
                    return fail("A Home Assistant webhook address looks like http://homeassistant.local:8123/api/webhook/your-id.");
                }
                Setup::HomeAssistant { url }
            }
            "discord" => Setup::Discord { url: service(&url, &discord, "/api/webhooks/", "A Discord webhook address starts with https://discord.com/api/webhooks/.")? },
            "slack" => Setup::Slack {
                url: service(&url, &["hooks.slack.com", "hooks.slack-gov.com"], "/services/", "A Slack webhook address starts with https://hooks.slack.com/services/.")?,
            },
            "telegram" => {
                let was = match old {
                    Some(Setup::Telegram { token, chat, called, .. }) => Some((token, chat, called)),
                    _ => None,
                };
                let token = kept("token", was.map(|w| w.0));
                if !rx!(r"^\d{5,20}:[A-Za-z0-9_-]{20,100}\z").is_match(&token) {
                    return fail("The bot token from BotFather looks like 123456789:ABC, with a long code after the colon.");
                }
                let (chat, topic) = (field("chat").trim().to_string(), field("topic").trim().to_string());
                if !chat.is_empty() && !rx!(r"^(?:-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{3,40})\z").is_match(&chat) {
                    return fail("A chat is a number such as 123456789, or a public channel such as @mychannel. Leave it empty to let AppGlue find it.");
                }
                if !topic.is_empty() && !rx!(r"^\d{1,12}\z").is_match(&topic) {
                    return fail("A topic is a number. Leave it empty if the group has no topics.");
                }
                let called = was.filter(|w| *w.1 == chat).map(|w| w.2.clone()).unwrap_or_default();
                Setup::Telegram { token, chat, topic, called }
            }
            "ntfy" => {
                let server = field("server").trim().trim_end_matches('/').to_string();
                let server = if server.is_empty() { "https://ntfy.sh".into() } else { web_address(&server, "The server address")? };
                let (was_topic, was_token) = match old {
                    Some(Setup::Ntfy { topic, token, .. }) => (Some(topic), Some(token)),
                    _ => (None, None),
                };
                let topic = kept("topic", was_topic);
                if !rx!(r"^[A-Za-z0-9_-]{1,64}\z").is_match(&topic) {
                    return fail("A topic holds only letters, digits, dashes and underscores, up to 64.");
                }
                let token = if field("no_token").is_empty() { kept("token", was_token) } else { String::new() };
                if token.contains(char::is_whitespace) || !token.is_ascii() || token.len() > 200 {
                    return fail("The access token holds a space, or is too long.");
                }
                Setup::Ntfy { server, topic, token }
            }
            "webhook" => {
                let (was_header, was_value) = match old {
                    Some(Setup::Webhook { header, value, .. }) => (Some(header), Some(value)),
                    _ => (None, None),
                };
                let header = field("header").trim().to_string();
                let value = kept("value", was_value.filter(|_| was_header.is_some_and(|h| h.eq_ignore_ascii_case(&header))));
                if !header.is_empty() && !rx!(r"^[A-Za-z0-9-]{1,60}\z").is_match(&header) || ["host", "content-length", "transfer-encoding", "connection"].contains(&header.to_lowercase().as_str()) {
                    return fail("That header name cannot be used.");
                }
                if value.len() > 1000 || !value.is_ascii() || has_controls(&value) || header.is_empty() && !field("value").trim().is_empty() {
                    return fail("Give the header both a name and a value, in plain characters.");
                }
                let body = field("body").trim().to_string();
                if chars(&body) > 4000 || !body.is_empty() && serde_json::from_str::<Value>(&body).is_err() {
                    return fail("The message format must be valid JSON, up to 4000 characters.");
                }
                Setup::Webhook { url: web_address(&url, "The webhook address")?, value: if header.is_empty() { String::new() } else { value }, header, body }
            }
            _ => return fail("That is not a place this app can send to."),
        })
    }

    /// Where it goes, without the secret part.
    pub fn to(&self) -> String {
        match self {
            Setup::HomeAssistant { url } | Setup::Discord { url } | Setup::Slack { url } | Setup::Webhook { url, .. } => address(url).host,
            Setup::Telegram { called, chat, .. } => if called.is_empty() { format!("chat {chat}") } else { called.clone() },
            Setup::Ntfy { server, .. } => address(server).host,
        }
    }

    /// The parts that the page may show again.
    pub fn shown(&self) -> Value {
        match self {
            Setup::Telegram { chat, topic, .. } => json!({"chat": chat, "topic": topic}),
            Setup::Ntfy { server, token, .. } => json!({"server": server, "has_token": !token.is_empty()}),
            Setup::Webhook { header, body, .. } => json!({"header": header, "body": body}),
            _ => json!({}),
        }
    }

    pub fn request(&self, m: &Message) -> Request {
        let plain = |url: &String, body: Value| Request { url: url.clone(), header: None, body };
        let all = |most: usize, mut head: String, text: &str, link: &str| {
            let room = most.saturating_sub(chars(&head) + chars(link) + 2);
            head += "\n";
            head += cut(text, room);
            if link.is_empty() { head } else { head + "\n" + link }
        };
        match self {
            Setup::HomeAssistant { url } => plain(url, standard(m)),
            Setup::Discord { url } => {
                let safe = |t: &str| rx!(r"([\\*_~|`>#\[\]])").replace_all(t, r"\$1").into_owned();
                let link = if m.link.is_empty() { String::new() } else { format!("<{}>", m.link) };
                // No mentions: text from an advisory must not ring everyone's phone.
                plain(url, json!({"content": all(2000, format!("**{}**", safe(&m.title)), &safe(&m.text), &link), "allowed_mentions": {"parse": []}}))
            }
            Setup::Slack { url } => {
                let safe = |t: &str| t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
                let link = if m.link.is_empty() { String::new() } else { format!("<{}>", m.link) };
                plain(url, json!({"text": all(4000, format!("*{}*", safe(&m.title)), &safe(&m.text), &link)}))
            }
            Setup::Telegram { token, chat, topic, .. } => {
                let mut body = json!({"chat_id": chat, "text": all(4096, m.title.clone(), &m.text, &m.link), "link_preview_options": {"is_disabled": true}});
                if let Ok(t) = topic.parse::<i64>() {
                    body["message_thread_id"] = json!(t);
                }
                plain(&format!("https://api.telegram.org/bot{token}/sendMessage"), body)
            }
            Setup::Ntfy { server, topic, token } => {
                let mut body = json!({"topic": topic, "title": m.title, "message": cut(&m.text, 1000), "priority": if m.urgent { 5 } else { 3 }});
                if !m.link.is_empty() {
                    body["click"] = json!(m.link);
                }
                Request { url: server.clone(), header: (!token.is_empty()).then(|| ("Authorization".into(), format!("Bearer {token}"))), body }
            }
            Setup::Webhook { url, header, value, body } => {
                let body = serde_json::from_str(body).map_or_else(|_| standard(m), |b| fill(b, m));
                Request { url: url.clone(), header: (!header.is_empty()).then(|| (header.clone(), value.clone())), body }
            }
        }
    }

    pub fn send(&self, m: &Message) -> Res<()> {
        let r = self.request(m);
        let mut q = util::WEB.post(&r.url).config().timeout_global(Some(std::time::Duration::from_secs(20))).build();
        if let Some((k, v)) = &r.header {
            q = q.header(k, v);
        }
        match q.send_json(&r.body) {
            Ok(a) if a.status().is_success() => Ok(()),
            Ok(a) => fail(format!("{} did not take the message (error {}){}", self.label(), a.status().as_u16(), self.hint(a.status().as_u16()))),
            Err(e) => fail(format!("{} could not be reached: {}.", self.label(), util::web_error(&e))),
        }
    }

    fn hint(&self, code: u16) -> &'static str {
        match (self, code) {
            (Setup::Telegram { .. }, 401 | 404) => ". The bot token is wrong or was revoked.",
            (Setup::Telegram { .. }, 400) => ". Check the chat and the topic.",
            (Setup::Telegram { .. }, 403) => ". Write to the bot first, or add it to the group.",
            (Setup::Discord { .. } | Setup::Slack { .. }, 401 | 403 | 404 | 410) => ". The webhook may have been deleted. Make a new one and change the address here.",
            (Setup::Ntfy { .. }, 401 | 403) => ". The topic needs an access token, or the token is wrong.",
            (_, 429) => ". It is getting too many messages. AppGlue tries again later.",
            (_, 300..=399) => ". It sent AppGlue on to another address, which AppGlue does not follow. Use the final address.",
            _ => ".",
        }
    }
}

/// The body that Home Assistant automations made for AppGlue expect.
fn standard(m: &Message) -> Value {
    json!({"type": m.kind, "title": m.title, "message": m.text, "level": if m.urgent { "urgent" } else { "normal" }, "url": m.link})
}

/// Put a message into the owner's own format, in one pass, so that words in the message are never taken for placeholders.
fn fill(v: Value, m: &Message) -> Value {
    match v {
        Value::String(s) => Value::String(
            rx!(r"\{(title|message|level|type|url)\}")
                .replace_all(&s, |c: &regex::Captures| match &c[1] {
                    "title" => m.title.clone(),
                    "message" => m.text.clone(),
                    "level" => if m.urgent { "urgent" } else { "normal" }.into(),
                    "type" => m.kind.into(),
                    _ => m.link.clone(),
                })
                .into_owned(),
        ),
        Value::Array(a) => a.into_iter().map(|x| fill(x, m)).collect(),
        Value::Object(o) => o.into_iter().map(|(k, x)| (k, fill(x, m))).collect(),
        other => other,
    }
}

/// The one chat that wrote to this bot lately: its number, and its name.
pub fn telegram_chat(answer: &Value) -> Res<(String, String)> {
    let mut found: IndexMap<String, String> = IndexMap::new();
    for u in answer["result"].as_array().into_iter().flatten() {
        for key in ["message", "channel_post", "my_chat_member"] {
            let chat = &u[key]["chat"];
            if let Some(id) = chat["id"].as_i64() {
                let name = ["title", "username", "first_name"].iter().find_map(|k| chat[k].as_str()).unwrap_or("your chat");
                found.insert(id.to_string(), cut(&util::squeeze(name), 60).into());
            }
        }
    }
    if found.len() > 1 {
        let list: Vec<String> = found.iter().take(10).map(|(id, name)| format!("{name}: {id}")).collect();
        return fail(format!("More than one chat wrote to this bot. Type the number of yours under Chat. {}", list.join(", ")));
    }
    found.into_iter().next().ok_or(Problem("No one has written to this bot yet. Open Telegram, send your bot any message, then come back and save again.".into()))
}

/// Ask Telegram which chat wrote to the bot.
pub fn find_telegram_chat(token: &str) -> Res<(String, String)> {
    let got = util::WEB.get(format!("https://api.telegram.org/bot{token}/getUpdates")).call();
    let mut r = got.map_err(|e| Problem(format!("Telegram could not be reached: {}.", util::web_error(&e))))?;
    match r.status().as_u16() {
        200 => telegram_chat(&r.body_mut().read_json().map_err(|_| Problem("Telegram's answer could not be read.".into()))?),
        401 | 404 => fail("Telegram does not know that bot token. Copy it again from BotFather."),
        409 => fail("Another program already reads this bot's messages, so AppGlue cannot find the chat. Type its number under Chat."),
        n => fail(format!("Telegram answered with error {n}.")),
    }
}
