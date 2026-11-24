use std::net::IpAddr;

use maxminddb::geoip2::city::Country;
use maxminddb::geoip2::City;
use mlua::prelude::{IntoLua, Lua, LuaValue};

use maxminddb::geoip2::Names;

use crate::db::Database;
use crate::GeoValue;

// Global maxmind city database shared between all workers
pub(crate) static DB: Database = Database::new();

/// Look up a localized name by ISO language code. maxminddb 0.27 exposes the
/// names map as a fixed struct, so only the languages it models are available.
fn name_for_lang<'a>(names: &Names<'a>, lang: &str) -> Option<&'a str> {
    match lang {
        "de" => names.german,
        "en" => names.english,
        "es" => names.spanish,
        "fr" => names.french,
        "ja" => names.japanese,
        "pt-BR" => names.brazilian_portuguese,
        "ru" => names.russian,
        "zh-CN" => names.simplified_chinese,
        _ => None,
    }
}

pub(crate) fn lookup<'a>(lua: &Lua, ip: IpAddr, props: &[String]) -> Option<LuaValue> {
    DB.check_status(lua);

    let db = DB.load();
    let reader = db.as_ref()?;
    let result = reader.lookup(ip).ok()?;
    let city = result.decode::<City>().ok().flatten()?;
    lookup_city(&city, props).and_then(|v| v.into_lua(lua).ok())
}

fn lookup_city<'a>(city: &'a City, props: &[String]) -> Option<GeoValue<'a>> {
    match props.get(0)?.as_str() {
        "city" => match props.get(1).map(|s| s.as_str()) {
            Some("names") => {
                if let Some(value) =
                    props.get(2).and_then(|lang| name_for_lang(&city.city.names, lang.as_str()))
                {
                    return Some(GeoValue::Str(value));
                }
            }
            Some(_) => {}
            None => {
                if let Some(value) = name_for_lang(&city.city.names, "en") {
                    return Some(GeoValue::Str(value));
                }
            }
        },
        "country" => {
            return lookup_country(&city.country, &props[1..]);
        }
        "registered_country" => {
            return lookup_country(&city.registered_country, &props[1..]);
        }
        "location" => match props.get(1).map(|s| s.as_str()) {
            Some("latitude") => {
                if let Some(lat) = city.location.latitude {
                    return Some(GeoValue::Float(lat));
                }
            }
            Some("longitude") => {
                if let Some(lon) = city.location.longitude {
                    return Some(GeoValue::Float(lon));
                }
            }
            Some("timezone") => {
                if let Some(tz) = city.location.time_zone {
                    return Some(GeoValue::Str(tz));
                }
            }
            Some("metro_code") => {
                if let Some(code) = city.location.metro_code {
                    return Some(GeoValue::UInt(code as u32));
                }
            }
            _ => {}
        },
        "postal" => match props.get(1).map(|s| s.as_str()) {
            Some("code") | None => {
                if let Some(code) = city.postal.code {
                    return Some(GeoValue::Str(code));
                }
            }
            _ => {}
        },
        "continent" => match props.get(1).map(|s| s.as_str()) {
            Some("code") | None => {
                if let Some(code) = city.continent.code {
                    return Some(GeoValue::Str(code));
                }
            }
            Some("names") => {
                if let Some(value) = props
                    .get(2)
                    .and_then(|lang| name_for_lang(&city.continent.names, lang.as_str()))
                {
                    return Some(GeoValue::Str(value));
                }
            }
            _ => {}
        },
        "subdivisions" | "subdivision" => {
            if let Some(index) = props.get(1).and_then(|s| s.parse::<usize>().ok()) {
                if let Some(subdivision) = city.subdivisions.get(index) {
                    match props.get(2).map(|s| s.as_str()) {
                        Some("names") => {
                            if let Some(value) = props
                                .get(3)
                                .and_then(|lang| name_for_lang(&subdivision.names, lang.as_str()))
                            {
                                return Some(GeoValue::Str(value));
                            }
                        }
                        Some("iso_code") | None => {
                            if let Some(code) = subdivision.iso_code {
                                return Some(GeoValue::Str(code));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        "traits" => {
            // maxminddb 0.27's shared Traits model only exposes is_anycast;
            // is_anonymous_proxy/is_satellite_provider moved to the separate
            // AnonymousIp record type and are no longer returned here.
            if props.get(1).map(|s| s.as_str()) == Some("is_anycast") {
                if let Some(is_anycast) = city.traits.is_anycast {
                    return Some(GeoValue::Bool(is_anycast));
                }
            }
        }
        _ => {}
    }
    None
}

fn lookup_country<'a>(country: &'a Country, props: &[String]) -> Option<GeoValue<'a>> {
    match props.get(0).map(|s| s.as_str()) {
        Some("names") => {
            if let Some(value) =
                props.get(2).and_then(|lang| name_for_lang(&country.names, lang.as_str()))
            {
                return Some(GeoValue::Str(value));
            }
        }
        Some("iso_code") | None => {
            if let Some(code) = country.iso_code {
                return Some(GeoValue::Str(code));
            }
        }
        Some("is_in_european_union") => {
            if let Some(is_eu) = country.is_in_european_union {
                return Some(GeoValue::Bool(is_eu));
            }
        }
        _ => {}
    }
    None
}
