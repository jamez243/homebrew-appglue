//! The HTML: templates that are part of the program, and the words and helpers they use.
use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use minijinja::{Environment, Value, value::Serde};

use crate::util::{Res, ago, quote};
use crate::views::{LABELS, strip};

macro_rules! templates {
    ($($name:literal),*) => { &[$(($name, include_str!(concat!("../templates/", $name)))),*] };
}
const TEMPLATES: &[(&str, &str)] = templates![
    "base.html", "_bits.html", "_code.html", "app.html", "apps.html", "code.html", "folders.html", "forgejo.html", "login.html", "missing.html",
    "package.html", "search.html", "settings.html", "setup.html", "welcome.html"
];

/// Anything that can be written as JSON, as a value for a template.
pub fn value(v: impl serde::Serialize) -> Value {
    Value::from(Serde(v))
}

/// Names and values for a template. The names given here win over those merged in.
#[macro_export]
macro_rules! names {
    (@one $k:ident) => { $crate::pages::value(&$k) };
    (@one $k:ident => $v:expr) => { $crate::pages::value(&$v) };
    ($(..$more:expr),+ $(,)?) => { minijinja::context! { $(..$more),+ } };
    ($($k:ident $(=> $v:expr)?),* $(, ..$more:expr)* $(,)?) => {
        minijinja::context! { $($k => $crate::names!(@one $k $(=> $v)?)),* $(, ..$more)* }
    };
}

/// Files that anyone may fetch: name, type, contents.
pub const STATIC: [(&str, &str, &str); 3] = [
    ("app.js", "text/javascript; charset=utf-8", include_str!("../static/app.js")),
    ("icon.svg", "image/svg+xml", include_str!("../static/icon.svg")),
    ("style.css", "text/css; charset=utf-8", include_str!("../static/style.css")),
];

pub fn app_url(name: &str) -> String {
    format!("/app/{}", quote(name))
}

pub fn package_url(ecosystem: &str, name: &str, version: &str) -> String {
    format!("/package/{}/{}?version={}", quote(ecosystem), quote(name), quote(version))
}

static ENV: LazyLock<Environment> = LazyLock::new(|| {
    let mut env = Environment::new();
    env.set_unknown_method_callback(minijinja_contrib::pycompat::unknown_method_callback);
    for (name, text) in TEMPLATES {
        env.add_template(name, text).expect("a valid template");
    }
    env.add_global("LABEL", value(HashMap::from(LABELS.map(|l| (l.0, l.1)))));
    env.add_global("MEANING", value(HashMap::from(LABELS.map(|l| (l.0, l.2)))));
    env.add_function("ago", |t: String| ago(&t));
    env.add_function("app_url", |n: String| app_url(&n));
    env.add_function("pkg_url", |r: Value| -> Result<String, minijinja::Error> {
        let part = |k: &str| r.get_attr(k).map(|v| v.to_string());
        Ok(package_url(&part("ecosystem")?, &part("name")?, &part("version")?))
    });
    env.add_function("strip", |a: Value| -> Result<Value, minijinja::Error> {
        let n = |k: &str| a.get_attr(k).map(|v| v.as_usize().unwrap_or(0));
        let counts = <BTreeMap<String, usize> as serde::Deserialize>::deserialize(a.get_attr("counts")?)?;
        Ok(value(strip(&counts, n("packages")?, n("looked_up")?)))
    });
    env
});

/// A page, with the names that the owner gave to apps.
pub fn render(name: &str, called: HashMap<String, String>, context: Value) -> Res<String> {
    let friendly = Value::from_function(move |n: String| called.get(&n).cloned().unwrap_or(n));
    let context = minijinja::context! { friendly, ..context };
    Ok(ENV.get_template(name)?.render(context)?)
}
