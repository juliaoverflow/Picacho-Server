//! PROPFIND and PROPPATCH: live properties for principals, collections,
//! calendars, address books and resources, plus dead properties stored
//! verbatim.
use super::*;
use crate::xml::{Element, Writer};

/// A resource as PROPFIND sees it.
pub enum Res {
    Root,
    Principals,
    Principal(Principal),
    /// One of a principal's delegate groups (proxy.rs).
    Proxy(Principal, bool),
    Group(file_groups::Group),
    /// The signed-in principal's notifications (invites.rs), and one of them.
    Notifications,
    Notification(invites::Note),
    SectionRoot(String),
    Node(Node),
}

impl Res {
    pub fn href(&self, user: &str) -> String {
        match self {
            Res::Root => "/dav/".into(),
            Res::Principals => "/dav/principals/".into(),
            Res::Principal(p) => href_principal(&p.username),
            Res::Proxy(p, writes) => proxy::href_group(&p.username, *writes),
            Res::Group(g) => g.href(),
            Res::Notifications => invites::href_notifications(user),
            Res::Notification(i) => invites::href_notification(user, i.id()),
            Res::SectionRoot(s) => format!("/dav/{s}/"),
            Res::Node(n) => href_node(user, &n.path, n.collection),
        }
    }
    fn is_collection(&self) -> bool {
        !matches!(self, Res::Node(n) if !n.collection) && !matches!(self, Res::Notification(_))
    }
}

/// Live properties returned for <allprop/> (RFC 4918 says computed and
/// expensive ones are only returned on request).
const ALLPROP: &[(&str, &str)] = &[
    (DAV, "resourcetype"),
    (DAV, "displayname"),
    (DAV, "getetag"),
    (DAV, "getcontentlength"),
    (DAV, "getcontenttype"),
    (DAV, "getlastmodified"),
    (DAV, "creationdate"),
    (DAV, "supportedlock"),
    (DAV, "lockdiscovery"),
];

/// Live properties we can name in <propname/> responses.
const LIVE: &[(&str, &str)] = &[
    (DAV, "resourcetype"),
    (DAV, "displayname"),
    (DAV, "getetag"),
    (DAV, "getcontentlength"),
    (DAV, "getcontenttype"),
    (DAV, "getlastmodified"),
    (DAV, "creationdate"),
    (DAV, "supportedlock"),
    (DAV, "lockdiscovery"),
    (DAV, "current-user-principal"),
    (DAV, "current-user-privilege-set"),
    (DAV, "owner"),
    (DAV, "supported-report-set"),
    (DAV, "sync-token"),
    (DAV, "quota-available-bytes"),
    (DAV, "quota-used-bytes"),
    (DAV, "resource-id"),
    (DAV, "parent-set"),
    (CS, "getctag"),
];

fn writable(ns: &str, name: &str) -> Option<&'static str> {
    match (ns, name) {
        (CALDAV, "calendar-availability") => Some("availability"),
        (CALDAV, "calendar-timezone-id") => Some("timezone_id"),
        (DAV, "displayname") => Some("displayname"),
        (CALDAV, "calendar-description") => Some("description"),
        (CARDDAV, "addressbook-description") => Some("description"),
        (CALDAV, "calendar-timezone") => Some("timezone"),
        (APPLE, "calendar-color") => Some("color"),
        (APPLE, "calendar-order") => Some("order"),
        (CALDAV, "schedule-calendar-transp") => Some("transp"),
        (CALDAV, n) => default_alarm_key(n),
        _ => None,
    }
}

/// The CalDAV default alarm properties (draft-daboo-valarm-extensions 9) and
/// the keys they're kept under; JMAP's default alerts are the same values.
pub const DEFAULT_ALARMS: &[(&str, &str)] = &[
    ("default-alarm-vevent-datetime", "alarm_vevent_datetime"),
    ("default-alarm-vevent-date", "alarm_vevent_date"),
    ("default-alarm-vtodo-datetime", "alarm_vtodo_datetime"),
    ("default-alarm-vtodo-date", "alarm_vtodo_date"),
];

fn default_alarm_key(name: &str) -> Option<&'static str> {
    DEFAULT_ALARMS.iter().find(|(n, _)| *n == name).map(|(_, k)| *k)
}

/// A calendar's default alarms kept under `key`: the stored text, or, for a
/// value a CalDAV client stored before these properties were understood,
/// the text of the dead property.
pub fn default_alarm_text(n: &Node, key: &str) -> Option<String> {
    if let Some(t) = n.prop_str(key) {
        return Some(t);
    }
    let (name, _) = DEFAULT_ALARMS.iter().find(|(_, k)| *k == key)?;
    let x = n.prop_str(&dead_key(CALDAV, name))?;
    crate::xml::parse(x.as_bytes()).ok().map(|e| e.text())
}

/// Set (Some) or remove (None) the default alarms kept under `key`, along
/// with any dead property a CalDAV client stored them in before.
pub fn set_default_alarm(props: &mut Map<String, Value>, key: &str, text: Option<String>) {
    if let Some((name, _)) = DEFAULT_ALARMS.iter().find(|(_, k)| *k == key) {
        props.remove(&dead_key(CALDAV, name));
    }
    match text {
        Some(t) => props.insert(key.into(), json!(t)),
        None => props.remove(key),
    };
}

/// Whether a collection's default alarms differ between two sets of
/// properties (as stored, or as dead properties from before).
pub fn default_alarms_changed(before: &Map<String, Value>, after: &Map<String, Value>) -> bool {
    DEFAULT_ALARMS.iter().any(|(name, key)| before.get(*key) != after.get(*key) || before.get(&dead_key(CALDAV, name)) != after.get(&dead_key(CALDAV, name)))
}

/// After a PROPPATCH: a calendar whose default alarms changed brings the
/// events using them up to date.
async fn refresh_if_alarms_changed(ctx: &Ctx, n: &Node, props: &Map<String, Value>) -> Result<()> {
    if n.is_calendar() && default_alarms_changed(&n.props, props) {
        store::refresh_default_alarms(&ctx.state, &ctx.principal, &Node { props: props.clone(), ..n.clone() }).await?;
    }
    Ok(())
}

/// A calendar's `calendar-timezone` for an IANA zone (RFC 7809 5.2: the
/// VTIMEZONE comes from the zone database), or None for an unknown zone.
pub fn calendar_timezone(id: &str) -> Option<String> {
    let year = crate::time::Utc::now().year();
    let z = tzdist::vtimezone_range(id, year - 1, year + 5)?;
    let cal = ical::Comp { name: "VCALENDAR".into(), props: vec![ical::Prop { name: "VERSION".into(), params: vec![], value: "2.0".into() }, ical::Prop { name: "PRODID".into(), params: vec![], value: "-//Picacho Server//DAV//EN".into() }], comps: vec![z] };
    Some(ical::serialize(&cal))
}

fn protected(ns: &str, name: &str) -> bool {
    LIVE.iter().any(|(n, x)| *n == ns && *x == name && name != "displayname")
        || matches!((ns, name), (CALDAV, "supported-calendar-component-set") | (CALDAV, "supported-calendar-data") | (CALDAV, "max-resource-size") | (CARDDAV, "supported-address-data") | (CARDDAV, "max-resource-size") | (CALDAV, "calendar-home-set") | (CARDDAV, "addressbook-home-set") | (DAV, "principal-URL") | (DAV, "invite") | (DAV, "share-access") | (DAV, "share-resource-uri") | (DAV, "notification-URL") | (DAV, "notificationtype") | (DAV, "ordering-type") | (CARDDAV, "directory-gateway") | (CALDAV, "schedule-outbox-URL") | (CALDAV, "schedule-inbox-URL") | (CALDAV, "max-attachment-size") | (CALDAV, "max-attachments-per-resource") | (CALDAV, "min-date-time") | (CALDAV, "max-date-time") | (CALDAV, "max-instances") | (CALDAV, "max-attendees-per-instance"))
}

fn dead_key(ns: &str, name: &str) -> String {
    format!("{{{ns}}}{name}")
}

/// The largest `calendar-availability` value taken (RFC 7953 8: the
/// complexity of availability is limited).
const MAX_AVAILABILITY_BYTES: usize = 256 * 1024;

/// Apply <set> properties (MKCOL/MKCALENDAR/PROPPATCH). Returns the names
/// that can't be set; when non-empty nothing should be stored.
pub fn apply_set(kind: &str, props: &mut Map<String, Value>, set: &[Element]) -> Vec<(String, String)> {
    let mut failed = vec![];
    for e in set {
        if e.is(CALDAV, "supported-calendar-component-set") && kind == "calendar" {
            let comps: Vec<String> = e.children_named(CALDAV, "comp").filter_map(|c| c.attr("name").map(|n| n.to_ascii_uppercase())).collect();
            if comps.is_empty() {
                failed.push((e.ns.clone(), e.name.clone()));
            } else {
                props.insert("components".into(), json!(comps.join(",")));
            }
            continue;
        }
        if e.is(CALDAV, "calendar-timezone") {
            let t = e.text();
            if !t.trim().is_empty() && ical::parse(&t).map(|c| !(c.name == "VCALENDAR" && c.comps.len() == 1 && c.comps[0].name == "VTIMEZONE")).unwrap_or(true) {
                failed.push((e.ns.clone(), e.name.clone()));
                continue;
            }
            match ical::timezone_of(&t) {
                Some(id) => props.insert("timezone_id".into(), json!(id)),
                None => props.remove("timezone_id"),
            };
        }
        // RFC 7953 7.2.4: VAVAILABILITY components, on the scheduling inbox.
        if e.is(CALDAV, "calendar-availability") {
            let t = e.text();
            let ok = kind == "schedule-inbox" && t.len() <= MAX_AVAILABILITY_BYTES && ical::parse(&t).is_ok_and(|c| ical::valid_availability_property(&c));
            if ok || t.trim().is_empty() {
                props.insert("availability".into(), json!(t));
            } else {
                failed.push((e.ns.clone(), e.name.clone()));
            }
            continue;
        }
        // RFC 7809 5.2: set by name; the VTIMEZONE comes from the zone database.
        if e.is(CALDAV, "calendar-timezone-id") {
            let id = e.text().trim().to_string();
            match calendar_timezone(&id) {
                Some(z) if kind == "calendar" => {
                    props.insert("timezone".into(), json!(z));
                    props.insert("timezone_id".into(), json!(id));
                }
                _ => failed.push((e.ns.clone(), e.name.clone())),
            }
            continue;
        }
        // RFC 6638 9.1: the value is an element, <C:opaque/> or <C:transparent/>.
        if e.is(CALDAV, "schedule-calendar-transp") {
            match e.elements().find(|c| c.ns == CALDAV).map(|c| c.name.as_str()) {
                Some(v @ ("opaque" | "transparent")) if kind == "calendar" => {
                    props.insert("transp".into(), json!(v));
                    // Set over CalDAV, every event counts again (JMAP "all").
                    props.remove(ATTENDING_KEY);
                }
                _ => failed.push((e.ns.clone(), e.name.clone())),
            }
            continue;
        }
        // Default alarms: VALARMs, on calendars and the calendar home.
        if let Some(k) = (e.ns == CALDAV).then(|| default_alarm_key(&e.name)).flatten() {
            let t = e.text();
            if matches!(kind, "calendar" | "calendar-home") && jscal::default_alerts_of(&t).is_some() {
                props.insert(k.into(), json!(t.trim()));
                props.remove(&dead_key(&e.ns, &e.name));
            } else {
                failed.push((e.ns.clone(), e.name.clone()));
            }
            continue;
        }
        if let Some(k) = writable(&e.ns, &e.name) {
            props.insert(k.into(), json!(e.text()));
        } else if protected(&e.ns, &e.name) {
            failed.push((e.ns.clone(), e.name.clone()));
        } else {
            props.insert(dead_key(&e.ns, &e.name), json!(e.to_fragment()));
        }
    }
    failed
}

fn http_date(t: i64) -> String {
    crate::time::http_date(t)
}

fn iso_date(t: i64) -> String {
    crate::time::utc_date(t)
}

/// Write one property's value into `w`. Returns false when the resource
/// doesn't have it.
pub async fn write_prop(ctx: &Ctx, res: &Res, ns: &str, name: &str, w: &mut Writer, req: Option<&Element>) -> bool {
    let user = ctx.principal.username.clone();
    let st = &ctx.state;
    let node = match res {
        Res::Node(n) => Some(n),
        _ => None,
    };
    if ctx.share == Some(share::Access::List) && !file_share::shown(ctx, node, ns, name).await {
        return false;
    }
    match (ns, name) {
        (DAV, "resourcetype") => {
            w.open(DAV, "resourcetype");
            if res.is_collection() {
                w.empty(DAV, "collection");
            }
            match res {
                Res::Principal(_) | Res::Group(_) => w.empty(DAV, "principal"),
                Res::Proxy(_, writes) => {
                    w.empty(DAV, "principal");
                    w.empty(CS, proxy::group_name(*writes));
                }
                Res::Node(n) if n.is_calendar() => w.empty(CALDAV, "calendar"),
                Res::Node(n) if n.kind == "schedule-inbox" => w.empty(CALDAV, "schedule-inbox"),
                Res::Node(n) if n.is_addressbook() => {
                    w.empty(CARDDAV, "addressbook");
                    // draft-daboo-carddav-directory-gateway: too large to
                    // read whole, apps search it.
                    if directory::is_virtual(n) && st.settings().directory.search_only {
                        w.empty(CARDDAV, "directory");
                    }
                }
                Res::Notifications => w.empty(DAV, "notifications"),
                _ => {}
            }
            w.close(DAV, "resourcetype");
        }
        (DAV, "displayname") => {
            let v = match res {
                Res::Principal(p) => if p.display_name.is_empty() { p.username.clone() } else { p.display_name.clone() },
                Res::Proxy(_, writes) => proxy::group_name(*writes).to_string(),
                Res::Group(g) => g.name.clone(),
                Res::Node(n) => match n.prop_str("displayname") {
                    Some(d) => d,
                    None if n.collection && !n.is_home() => n.name().to_string(),
                    None => return false,
                },
                _ => return false,
            };
            w.text_el(DAV, "displayname", &v);
        }
        (DAV, "getetag") if matches!(res, Res::Notification(_)) => {
            let Res::Notification(i) = res else { return false };
            w.text_el(DAV, name, &i.etag());
        }
        (DAV, "getetag") => match node {
            Some(n) if !n.collection => w.text_el(DAV, "getetag", &n.etag),
            _ => return false,
        },
        (DAV, "getcontentlength") => match node {
            Some(n) => w.text_el(DAV, "getcontentlength", &if n.collection { 0 } else { n.size }.to_string()),
            _ => return false,
        },
        (DAV, "getcontenttype") if matches!(res, Res::Notification(_)) => w.text_el(DAV, name, "application/davnotification+xml"),
        (DAV, "getcontenttype") => match node {
            Some(n) if !n.collection => w.text_el(DAV, "getcontenttype", if n.ctype.is_empty() { "application/octet-stream" } else { &n.ctype }),
            Some(n) if n.collection => w.text_el(DAV, "getcontenttype", "httpd/unix-directory"),
            _ => return false,
        },
        (DAV, "getlastmodified") => match node {
            Some(n) => w.text_el(DAV, "getlastmodified", &http_date(n.updated_at)),
            None => return false,
        },
        (DAV, "creationdate") => match node {
            Some(n) => w.text_el(DAV, "creationdate", &iso_date(n.created_at)),
            None => return false,
        },
        (DAV, "supportedlock") if node.is_some_and(directory::is_virtual) => w.empty(DAV, "supportedlock"),
        (DAV, "supportedlock") => {
            w.open(DAV, "supportedlock");
            for scope in ["exclusive", "shared"] {
                w.open(DAV, "lockentry");
                w.open(DAV, "lockscope");
                w.empty(DAV, scope);
                w.close(DAV, "lockscope");
                w.open(DAV, "locktype");
                w.empty(DAV, "write");
                w.close(DAV, "locktype");
                w.close(DAV, "lockentry");
            }
            w.close(DAV, "supportedlock");
        }
        (DAV, "lockdiscovery") => {
            let path = match node {
                Some(n) => n.path.clone(),
                None => String::new(),
            };
            w.open(DAV, "lockdiscovery");
            if !path.is_empty() {
                for l in locks::active_for(st, ctx.principal.id, &path).await {
                    locks::write_activelock(w, &l, &user);
                }
            }
            w.close(DAV, "lockdiscovery");
        }
        // RFC 5842 3.1: the same in every binding of a resource, and only there.
        (DAV, "resource-id") => {
            let id = match res {
                Res::Node(n) if !directory::is_virtual(n) => bind::resource_id(st, "node", n.resource_id).await,
                Res::Principal(p) => bind::resource_id(st, "principal", p.id).await,
                _ => return false,
            };
            let Ok(id) = id else { return false };
            w.open(DAV, "resource-id");
            w.text_el(DAV, "href", &id);
            w.close(DAV, "resource-id");
        }
        // RFC 5842 3.2: where the resource is bound, and by what name.
        (DAV, "parent-set") => {
            let Some(n) = node.filter(|n| !directory::is_virtual(n)) else { return false };
            let mut bindings = if n.collection { vec![n.clone()] } else { st.db.dav_bindings(ctx.principal.id, n.resource_id).await.unwrap_or_default() };
            if let Some(me) = ctx.me.as_ref().filter(|_| file_share::in_files(&n.path)) {
                let seen = file_share::grants(st, ctx.principal.id, me.id).await.unwrap_or_default();
                bindings.retain(|b| seen.at(&b.path).is_some());
            }
            w.open(DAV, "parent-set");
            for b in &bindings {
                w.open(DAV, "parent");
                if b.parent.is_empty() {
                    // A home, bound in its section by the owner's name.
                    w.text_el(DAV, "href", &format!("/dav/{}/", b.section()));
                    w.text_el(DAV, "segment", &user);
                } else {
                    w.text_el(DAV, "href", &href_node(&user, &b.parent, true));
                    w.text_el(DAV, "segment", b.name());
                }
                w.close(DAV, "parent");
            }
            w.close(DAV, "parent-set");
        }
        // draft-pot-webdav-notifications: where invitations are, and what
        // one is.
        (DAV, "notification-URL") => match res {
            Res::Principal(p) if p.id == ctx.me().id && st.settings().dav.sharing => {
                w.open(DAV, name);
                w.text_el(DAV, "href", &invites::href_notifications(&p.username));
                w.close(DAV, name);
            }
            _ => return false,
        },
        (DAV, "notificationtype") => {
            let Res::Notification(i) = res else { return false };
            w.open(DAV, name);
            w.empty(DAV, i.kind());
            w.close(DAV, name);
        }
        (DAV, "invite") | (DAV, "share-access") | (DAV, "share-resource-uri") => match node.filter(|n| (n.is_calendar() || n.is_addressbook()) && !directory::is_virtual(n) && st.settings().dav.sharing) {
            Some(n) if name == "share-access" => return invites::write_share_access(ctx, n, w).await,
            Some(n) if name == "invite" && manage::runs(ctx, n).await => invites::write_invite(ctx, n, w).await,
            Some(_) if name == "share-resource-uri" => {
                w.open(DAV, name);
                w.text_el(DAV, "href", &res.href(&user));
                w.close(DAV, name);
            }
            _ => return false,
        },
        // RFC 3648 §4.1.1.
        (DAV, "ordering-type") => match node.filter(|n| n.collection) {
            Some(n) => {
                w.open(DAV, name);
                w.text_el(DAV, "href", if order::is_ordered(n) { "DAV:custom" } else { "DAV:unordered" });
                w.close(DAV, name);
            }
            None => return false,
        },
        (CARDDAV, "directory-gateway") => match res {
            Res::Principal(p) if p.id == ctx.me().id && st.settings().directory.search_only && ctx.me.is_none() && matches!(directory::active(ctx).await, Ok(true)) => {
                w.open(CARDDAV, name);
                w.text_el(DAV, "href", &href_node(&p.username, directory::PATH, true));
                w.close(CARDDAV, name);
            }
            _ => return false,
        },
        (DAV, "current-user-principal") => {
            w.open(DAV, "current-user-principal");
            w.text_el(DAV, "href", &href_principal(&ctx.me().username));
            w.close(DAV, "current-user-principal");
        }
        (DAV, "principal-URL") => match res {
            Res::Principal(_) | Res::Proxy(..) | Res::Group(_) => {
                w.open(DAV, "principal-URL");
                w.text_el(DAV, "href", &res.href(&user));
                w.close(DAV, "principal-URL");
            }
            _ => return false,
        },
        (DAV, "owner") => {
            w.open(DAV, "owner");
            w.text_el(DAV, "href", &href_principal(&user));
            w.close(DAV, "owner");
        }
        (DAV, "principal-collection-set") => {
            w.open(DAV, "principal-collection-set");
            w.text_el(DAV, "href", "/dav/principals/");
            w.close(DAV, "principal-collection-set");
        }
        (DAV, "current-user-privilege-set") if ctx.share.is_some() && !matches!(res, Res::Principal(_)) => {
            // A sharee: what the grant allows (RFC 3744 5.4). Listing a
            // home, each collection reports its own grant, not the home's.
            let mut access = ctx.share.unwrap();
            if let (Some(n), Some(me)) = (node, ctx.me.as_ref()) {
                if let Ok(Some(a)) = share::access(&ctx.state, &ctx.principal, me, &n.path).await {
                    access = a;
                }
            }
            w.open(DAV, "current-user-privilege-set");
            for (pns, p) in access.privileges() {
                w.open(DAV, "privilege");
                w.empty(pns, p);
                w.close(DAV, "privilege");
            }
            // A delegate who runs the owner's calendars (manage.rs).
            let more: &[&str] = match (node, ctx.me.as_ref()) {
                (Some(n), Some(_)) if n.is_calendar() && manage::runs(ctx, n).await => &["share", "read-acl", "write-acl"],
                (Some(n), Some(me)) if n.kind == "calendar-home" && manage::manages(&ctx.state, ctx.principal.id, me.id).await => &["bind", "unbind"],
                _ => &[],
            };
            for p in more {
                w.open(DAV, "privilege");
                w.empty(DAV, p);
                w.close(DAV, "privilege");
            }
            w.close(DAV, "current-user-privilege-set");
        }
        (DAV, "current-user-privilege-set") => {
            w.open(DAV, "current-user-privilege-set");
            let privs: &[&str] = if ctx.read_only || node.is_some_and(directory::is_virtual) {
                &["read", "read-current-user-privilege-set"]
            } else {
                &["all", "read", "write", "write-properties", "write-content", "bind", "unbind", "unlock", "read-acl", "read-current-user-privilege-set"]
            };
            // Changing who a folder is shared with is part of "all".
            let files = node.is_some_and(|n| file_share::in_files(&n.path));
            let acl = (files && ctx.read_only && ctx.shares_files).then_some(&"write-acl");
            for p in privs.iter().filter(|p| **p != "all" || !files || ctx.shares_files).chain(acl) {
                w.open(DAV, "privilege");
                w.empty(DAV, p);
                w.close(DAV, "privilege");
            }
            // draft-pot-webdav-resource-sharing §4.2.
            if !ctx.read_only && st.settings().dav.sharing && node.is_some_and(|n| (n.is_calendar() || n.is_addressbook()) && !directory::is_virtual(n)) {
                w.open(DAV, "privilege");
                w.empty(DAV, "share");
                w.close(DAV, "privilege");
            }
            if !ctx.read_only && node.is_some_and(|n| n.is_calendar()) {
                w.open(DAV, "privilege");
                w.empty(CALDAV, "read-free-busy");
                w.close(DAV, "privilege");
            }
            w.close(DAV, "current-user-privilege-set");
        }
        // Only those who may share a collection read its ACL.
        (DAV, "acl") if ctx.me.is_some() && !matches!(node, Some(n) if manage::runs(ctx, n).await) => return false,
        (DAV, "acl") if node.is_some_and(|n| n.is_calendar() || n.is_addressbook() || file_share::in_files(&n.path)) => share::write_acl(ctx, node.unwrap(), w).await,
        (DAV, "acl-restrictions") => {
            w.open(DAV, "acl-restrictions");
            w.empty(DAV, "grant-only");
            w.empty(DAV, "no-invert");
            w.close(DAV, "acl-restrictions");
        }
        (DAV, "inherited-acl-set") => {
            let mut above: Vec<String> = match node {
                Some(n) if ctx.me.is_none() => file_share::inherited(ctx, n).await.into_iter().map(|x| x.2).collect(),
                _ => vec![],
            };
            above.dedup();
            w.open(DAV, name);
            for p in &above {
                w.text_el(DAV, "href", &href_node(&user, p, true));
            }
            w.close(DAV, name);
        }
        (DAV, "supported-privilege-set") => {
            // all > read (> read-free-busy), write (> write-content, write-properties, bind, unbind).
            let leaf = |w: &mut Writer, ns: &str, n: &str, d: &str| {
                w.open(DAV, "supported-privilege");
                w.open(DAV, "privilege");
                w.empty(ns, n);
                w.close(DAV, "privilege");
                w.text_el(DAV, "description", d);
                w.close(DAV, "supported-privilege");
            };
            w.open(DAV, "supported-privilege-set");
            w.open(DAV, "supported-privilege");
            w.open(DAV, "privilege");
            w.empty(DAV, "all");
            w.close(DAV, "privilege");
            w.empty(DAV, "abstract");
            w.text_el(DAV, "description", "Everything");
            w.open(DAV, "supported-privilege");
            w.open(DAV, "privilege");
            w.empty(DAV, "read");
            w.close(DAV, "privilege");
            w.text_el(DAV, "description", "Read");
            if node.is_some_and(|n| n.is_calendar()) {
                leaf(w, CALDAV, "read-free-busy", "Read free/busy time");
            }
            w.close(DAV, "supported-privilege");
            w.open(DAV, "supported-privilege");
            w.open(DAV, "privilege");
            w.empty(DAV, "write");
            w.close(DAV, "privilege");
            w.text_el(DAV, "description", "Write");
            leaf(w, DAV, "write-content", "Write content");
            leaf(w, DAV, "write-properties", "Write properties");
            leaf(w, DAV, "bind", "Add members");
            leaf(w, DAV, "unbind", "Remove members");
            w.close(DAV, "supported-privilege");
            if node.is_some_and(|n| n.is_calendar() || n.is_addressbook()) {
                leaf(w, DAV, "share", "Share with others");
            }
            w.close(DAV, "supported-privilege");
            w.close(DAV, "supported-privilege-set");
        }
        (DAV, "acl") => {
            w.open(DAV, "acl");
            w.open(DAV, "ace");
            w.open(DAV, "principal");
            w.text_el(DAV, "href", &href_principal(&user));
            w.close(DAV, "principal");
            w.open(DAV, "grant");
            w.open(DAV, "privilege");
            w.empty(DAV, "all");
            w.close(DAV, "privilege");
            w.close(DAV, "grant");
            w.empty(DAV, "protected");
            w.close(DAV, "ace");
            w.close(DAV, "acl");
        }
        (DAV, "supported-report-set") => {
            let reports: Vec<(&str, &str)> = match res {
                Res::Node(n) if n.kind == "schedule-inbox" => vec![(CALDAV, "calendar-query"), (CALDAV, "calendar-multiget"), (DAV, "sync-collection")],
                Res::Node(n) if n.is_calendar() => vec![(CALDAV, "calendar-query"), (CALDAV, "calendar-multiget"), (CALDAV, "free-busy-query"), (DAV, "sync-collection"), (DAV, "expand-property")],
                Res::Node(n) if n.is_addressbook() => vec![(CARDDAV, "addressbook-query"), (CARDDAV, "addressbook-multiget"), (DAV, "sync-collection"), (DAV, "expand-property")],
                Res::Node(n) if n.collection => vec![(DAV, "sync-collection"), (DAV, "expand-property")],
                Res::Principal(_) | Res::Principals => vec![(DAV, "principal-property-search"), (DAV, "principal-search-property-set"), (DAV, "expand-property")],
                _ => vec![(DAV, "expand-property")],
            };
            w.open(DAV, "supported-report-set");
            for (rns, r) in reports {
                w.open(DAV, "supported-report");
                w.open(DAV, "report");
                w.empty(rns, r);
                w.close(DAV, "report");
                w.close(DAV, "supported-report");
            }
            w.close(DAV, "supported-report-set");
        }
        (DAV, "sync-token") | (CS, "getctag") => match node {
            Some(n) if n.collection && directory::is_virtual(n) => {
                let t = directory::token(n);
                w.text_el(ns, name, &if name == "sync-token" { t } else { format!("\"{}\"", t.rsplit('/').next().unwrap_or("")) });
            }
            Some(n) if n.collection => {
                let t = st.db.dav_sync_token(n.id).await.unwrap_or(0);
                let v = if name == "sync-token" { format!("http://picacho.mail/ns/sync/{}-{t}", n.id) } else { format!("\"{}-{t}\"", n.id) };
                w.text_el(ns, name, &v);
            }
            _ => return false,
        },
        (DAV, "quota-available-bytes") | (DAV, "quota-used-bytes") => match node {
            Some(n) if n.collection && !directory::is_virtual(n) => {
                let p = st.db.dav_principal_by_id(ctx.principal.id).await.ok().flatten().unwrap_or_else(|| ctx.principal.clone());
                if name == "quota-used-bytes" {
                    w.text_el(DAV, name, &p.used_bytes.to_string());
                } else if p.quota_bytes > 0 {
                    w.text_el(DAV, name, &(p.quota_bytes - p.used_bytes).max(0).to_string());
                } else {
                    return false;
                }
            }
            _ => return false,
        },
        (DAV, "group-membership") | (DAV, "group-member-set") | (DAV, "alternate-URI-set") => match res {
            Res::Principal(p) => {
                w.open(DAV, name);
                if name == "alternate-URI-set" && !p.email.is_empty() {
                    w.text_el(DAV, "href", &format!("mailto:{}", p.email));
                }
                if name == "group-membership" && p.id == ctx.me().id {
                    proxy::write_for(st, p, None, w).await;
                    if ctx.shares_files {
                        for g in file_groups::of(st, p.id).await.unwrap_or_default() {
                            w.text_el(DAV, "href", &g.href());
                        }
                    }
                }
                w.close(DAV, name);
            }
            // Who is in it isn't for everyone who can share with it.
            Res::Group(_) if name == "group-member-set" => return false,
            Res::Group(_) => w.empty(DAV, name),
            Res::Proxy(p, writes) => {
                w.open(DAV, name);
                if name == "group-member-set" {
                    proxy::write_members(st, p, *writes, w).await;
                }
                w.close(DAV, name);
            }
            _ => return false,
        },
        (CS, "calendar-proxy-read-for") | (CS, "calendar-proxy-write-for") => match res {
            Res::Principal(p) if p.id == ctx.me().id && proxy::on(st) => {
                w.open(CS, name);
                proxy::write_for(st, p, Some(name == "calendar-proxy-write-for"), w).await;
                w.close(CS, name);
            }
            _ => return false,
        },
        (push::PUSH, _) => return push::write_prop(st, node, name, w).await,
        (CALDAV, "calendar-home-set") | (CARDDAV, "addressbook-home-set") => match res {
            Res::Principal(p) => {
                w.open(ns, name);
                let sec = if ns == CALDAV { "calendars" } else { "addressbooks" };
                w.text_el(DAV, "href", &format!("/dav/{sec}/{}/", pct_encode(&p.username)));
                // RFC 4791 6.2.1: several homes; others' homes hold what they share.
                if p.id == ctx.me().id {
                    for owner in share::shared_homes(st, p, sec).await {
                        w.text_el(DAV, "href", &format!("/dav/{sec}/{}/", pct_encode(&owner)));
                    }
                }
                w.close(ns, name);
            }
            _ => return false,
        },
        (CALDAV, "calendar-user-address-set") | (CS, "email-address-set") => match res {
            Res::Principal(p) => {
                w.open(ns, name);
                // RFC 6638 2.4.1: the preferred one first. All of them are for
                // the person; those they share with don't see masked ones, and
                // others see only the main one.
                let known = p.id == ctx.me().id || share::shares_with(st, ctx.me(), p).await;
                let mut emails = match known {
                    true => itip::own_addresses(st, p).await.unwrap_or_default(),
                    false => vec![],
                };
                if p.id != ctx.me().id {
                    let mut shown = vec![];
                    for e in emails {
                        if matches!(st.db.is_masked(&e).await, Ok(false)) {
                            shown.push(e);
                        }
                    }
                    emails = shown;
                }
                let emails = if emails.is_empty() { vec![if p.email.is_empty() { p.username.clone() } else { p.email.clone() }] } else { emails };
                for email in &emails {
                    if ns == CS {
                        w.text_el(CS, "email-address", email);
                    }
                    // (The Picacho app reads hrefs in either set.)
                    if ns == CS || email.contains('@') {
                        w.text_el(DAV, "href", &format!("mailto:{email}"));
                    }
                }
                if ns == CALDAV {
                    w.text_el(DAV, "href", &href_principal(&p.username));
                }
                w.close(ns, name);
            }
            _ => return false,
        },
        // RFC 6638: where free/busy requests are POSTed (see schedule.rs).
        (CALDAV, "schedule-outbox-URL") => match res {
            Res::Principal(p) => {
                w.open(ns, name);
                w.text_el(DAV, "href", &format!("/dav/calendars/{}/outbox/", pct_encode(&p.username)));
                w.close(ns, name);
            }
            _ => return false,
        },
        // RFC 6638 2.2: where the server delivers scheduling messages.
        (CALDAV, "schedule-inbox-URL") => match res {
            Res::Principal(p) => {
                w.open(ns, name);
                w.text_el(DAV, "href", &format!("/dav/calendars/{}/inbox/", pct_encode(&p.username)));
                w.close(ns, name);
            }
            _ => return false,
        },
        // RFC 6638 9.2: the calendar invitations go into.
        (CALDAV, "schedule-default-calendar-URL") => match node {
            Some(n) if n.kind == "schedule-inbox" => {
                let Ok(Some(c)) = itip::default_calendar(st, ctx.principal.id).await else { return false };
                w.open(ns, name);
                w.text_el(DAV, "href", &href_node(&user, &c.path, true));
                w.close(ns, name);
            }
            _ => return false,
        },
        // RFC 7953 7.2.4: the account's availability, on its scheduling inbox.
        (CALDAV, "calendar-availability") => match node {
            Some(n) if n.kind == "schedule-inbox" => match n.prop_str("availability") {
                Some(a) if !a.is_empty() => w.text_el(CALDAV, name, &a),
                _ => return false,
            },
            _ => return false,
        },
        // RFC 5995 3.2: where to POST new members.
        (DAV, "add-member") => match node {
            Some(n) if n.collection && !n.is_home() && n.kind != "schedule-inbox" && !directory::is_virtual(n) => {
                w.open(DAV, "add-member");
                w.text_el(DAV, "href", &format!("{};add-member", href_node(&user, &n.path, true)));
                w.close(DAV, "add-member");
            }
            _ => return false,
        },
        // RFC 6638 3.2.10.
        (CALDAV, "schedule-tag") => match node.and_then(|n| n.prop_str("schedule_tag")) {
            Some(t) => w.text_el(CALDAV, name, &t),
            None => return false,
        },
        (CALDAV, "calendar-user-type") => match res {
            Res::Principal(_) => w.text_el(CALDAV, name, "INDIVIDUAL"),
            _ => return false,
        },
        (CARDDAV, "principal-address") => return false,
        (CALDAV, "calendar-description") | (CARDDAV, "addressbook-description") => match node {
            Some(n) if (n.is_calendar() && ns == CALDAV) || (n.is_addressbook() && ns == CARDDAV) => match n.prop_str("description") {
                Some(d) => w.text_el(ns, name, &d),
                None => return false,
            },
            _ => return false,
        },
        (CALDAV, "calendar-timezone") => match node.and_then(|n| n.prop_str("timezone")) {
            Some(t) if !t.is_empty() => w.text_el(CALDAV, name, &t),
            _ => return false,
        },
        // RFC 7809 5.2: the calendar's time zone by name.
        (CALDAV, "calendar-timezone-id") => match node.filter(|n| n.is_calendar()).and_then(|n| n.prop_str("timezone_id").or_else(|| n.prop_str("timezone").and_then(|t| ical::timezone_of(&t)))) {
            Some(t) if !t.is_empty() => w.text_el(CALDAV, name, &t),
            _ => return false,
        },
        // RFC 7809 5.1: where standard time zones are described.
        (CALDAV, "timezone-service-set") => match node {
            Some(n) if n.kind == "calendar-home" || n.is_calendar() => {
                w.open(CALDAV, name);
                w.text_el(DAV, "href", &format!("{}/.well-known/timezone", ctx.base));
                w.close(CALDAV, name);
            }
            _ => return false,
        },
        // RFC 7529 10.1: the calendar systems RSCALE rules may use.
        (CALDAV, "supported-rscale-set") => match node {
            Some(n) if n.is_calendar() || n.kind == "calendar-home" => {
                w.open(CALDAV, name);
                for r in super::rscale::SUPPORTED {
                    w.text_el(CALDAV, "supported-rscale", r);
                }
                w.close(CALDAV, name);
            }
            _ => return false,
        },
        (APPLE, "calendar-color") | (APPLE, "calendar-order") => {
            let Some(n) = node else { return false };
            let key = if name == "calendar-color" { "color" } else { "order" };
            match n.prop_str(key) {
                Some(v) => w.text_el(APPLE, name, &v),
                None => return false,
            }
        }
        (CALDAV, "schedule-calendar-transp") => match node {
            Some(n) if n.is_calendar() => {
                w.open(CALDAV, name);
                w.empty(CALDAV, if n.prop_str("transp").is_some_and(|t| t.contains("transparent")) { "transparent" } else { "opaque" });
                w.close(CALDAV, name);
            }
            _ => return false,
        },
        (CALDAV, "supported-calendar-component-set") => match node {
            Some(n) if n.is_calendar() => {
                w.open(CALDAV, name);
                for c in n.prop_str("components").unwrap_or_else(|| "VEVENT,VTODO,VJOURNAL,VAVAILABILITY".into()).split(',').filter(|s| !s.is_empty()) {
                    w.open_attrs(CALDAV, "comp", &[("name", c)]);
                    w.close(CALDAV, "comp");
                }
                w.close(CALDAV, name);
            }
            _ => return false,
        },
        (CALDAV, "supported-calendar-data") => match node {
            Some(n) if n.is_calendar() || n.kind == "schedule-inbox" || n.kind == "calendar-home" => {
                w.open(CALDAV, name);
                // iCalendar, jCal (RFC 7265) and xCal (RFC 6321).
                for t in ["text/calendar", jcal::CAL_JSON, jcal::CAL_XML] {
                    w.open_attrs(CALDAV, "calendar-data", &[("content-type", t), ("version", "2.0")]);
                    w.close(CALDAV, "calendar-data");
                }
                w.close(CALDAV, name);
            }
            _ => return false,
        },
        (CARDDAV, "supported-address-data") => match node {
            Some(n) if n.is_addressbook() => {
                w.open(CARDDAV, name);
                for (t, v) in [("text/vcard", "3.0"), ("text/vcard", "4.0"), (jcal::CARD_JSON, "4.0"), (jcal::CARD_XML, "4.0")] {
                    w.open_attrs(CARDDAV, "address-data-type", &[("content-type", t), ("version", v)]);
                    w.close(CARDDAV, "address-data-type");
                }
                w.close(CARDDAV, name);
            }
            _ => return false,
        },
        // RFC 8607 6: managed attachment limits, on calendars and the home.
        (CALDAV, "max-attachment-size") | (CALDAV, "max-attachments-per-resource") => match node {
            Some(n) if n.is_calendar() || n.kind == "calendar-home" => {
                let v = if name == "max-attachment-size" { attach::max_size(st) } else { attach::MAX_PER_RESOURCE as u64 };
                w.text_el(CALDAV, name, &v.to_string());
            }
            _ => return false,
        },
        (CALDAV, "max-attendees-per-instance") => match node {
            Some(n) if n.is_calendar() => w.text_el(CALDAV, name, &ical::MAX_ATTENDEES.to_string()),
            _ => return false,
        },
        // RFC 4791 5.2.6-5.2.8: what validate_calendar holds objects to.
        (CALDAV, "min-date-time") | (CALDAV, "max-date-time") | (CALDAV, "max-instances") => match node {
            Some(n) if n.is_calendar() => {
                let v = match name {
                    "min-date-time" => ical::MIN_DATE_TIME.to_string(),
                    "max-date-time" => ical::MAX_DATE_TIME.to_string(),
                    _ => ical::MAX_INSTANCES.to_string(),
                };
                w.text_el(CALDAV, name, &v);
            }
            _ => return false,
        },
        (CALDAV, "max-resource-size") | (CARDDAV, "max-resource-size") => match node {
            Some(n) if n.is_calendar() || n.is_addressbook() => w.text_el(ns, name, &st.settings().dav.max_resource_bytes.to_string()),
            _ => return false,
        },
        (CALDAV, "calendar-data") | (CARDDAV, "address-data") => match node {
            Some(n) if !n.collection && (n.comp == "VCARD") == (ns == CARDDAV) && !n.comp.is_empty() => {
                let Ok(data) = read_blob(st, n).await else { return false };
                let text = String::from_utf8_lossy(&data).to_string();
                let out = match req.filter(|r| r.elements().next().is_some()) {
                    Some(r) => match ical::parse(&text) {
                        Ok(mut c) => {
                            if r.child(CALDAV, "expand").is_some() {
                                let zone = match r.child(CALDAV, "timezone") {
                                    Some(z) => Some(z.text()),
                                    None => st.db.dav_node(ctx.principal.id, &n.parent).await.ok().flatten().and_then(|p| super::schedule::zone_of(&p)),
                                };
                                if let Some(z) = zone {
                                    ical::apply_floating(&mut c, &z);
                                }
                            }
                            ical::serialize(&ical::select(r, &c))
                        }
                        Err(_) => text,
                    },
                    None => text,
                };
                // RFC 7809: standard time zones by reference.
                let out = if ctx.no_tz && ns == CALDAV { tzdist::strip_standard_zones(&out) } else { out };
                // The form the REPORT asked for (RFC 7265 / 7095 / 6321 / 6351).
                let ct = req.and_then(|r| r.attr("content-type")).unwrap_or("");
                let out = jcal::from_native(ct, &out).unwrap_or(out);
                match req.and_then(|r| r.attr("content-type")) {
                    Some(t) if !t.starts_with("text/") => w.open_attrs(ns, name, &[("content-type", t)]),
                    _ => w.open(ns, name),
                }
                w.text(&out);
                w.close(ns, name);
            }
            _ => return false,
        },
        (CALDAV, _) if default_alarm_key(name).is_some() => match node.and_then(|n| default_alarm_text(n, default_alarm_key(name).unwrap_or_default())) {
            Some(t) => w.text_el(CALDAV, name, &t),
            None => return false,
        },
        _ => {
            // Dead property?
            let Some(n) = node else { return false };
            let Some(x) = n.props.get(&dead_key(ns, name)).and_then(|v| v.as_str()) else { return false };
            match crate::xml::parse(x.as_bytes()) {
                Ok(e) => w.element(&e),
                Err(_) => return false,
            }
        }
    }
    true
}

/// Which properties a PROPFIND asked for.
pub enum Want {
    All(Vec<(String, String)>),
    Names,
    Props(Vec<Element>),
}

fn dead_names(res: &Res) -> Vec<(String, String)> {
    match res {
        Res::Node(n) => n
            .props
            .keys()
            .filter_map(|k| {
                // Default alarms are set like dead properties, so listed with them.
                if let Some((name, _)) = DEFAULT_ALARMS.iter().find(|(_, key)| key == k) {
                    return Some((CALDAV.to_string(), name.to_string()));
                }
                let k = k.strip_prefix('{')?;
                let (ns, name) = k.split_once('}')?;
                Some((ns.to_string(), name.to_string()))
            })
            .collect(),
        _ => vec![],
    }
}

/// One <D:response> for a resource.
pub async fn response(ctx: &Ctx, res: &Res, want: &Want, w: &mut Writer) {
    let own;
    let res = match res {
        Res::Node(n) if ctx.me.is_some() && n.is_calendar() => {
            own = Res::Node(personal::shown(ctx, n).await);
            &own
        }
        _ => res,
    };
    let user = ctx.principal.username.clone();
    w.open(DAV, "response");
    w.text_el(DAV, "href", &res.href(&user));
    let mut found = Writer::new();
    let mut missing: Vec<(String, String)> = vec![];
    // Write found props into a scratch writer sharing our prefixes.
    found = found.prefix("D", DAV).prefix("C", CALDAV).prefix("CR", CARDDAV).prefix("CS", CS).prefix("A", APPLE);
    found.open(DAV, "x");
    let mut any = false;
    match want {
        Want::Names => {
            for (ns, n) in LIVE.iter().map(|(a, b)| (a.to_string(), b.to_string())).chain(dead_names(res).into_iter().filter(|_| ctx.share != Some(share::Access::List))) {
                found.empty(&ns, &n);
                any = true;
            }
        }
        Want::All(include) => {
            for (ns, n) in ALLPROP.iter().map(|(a, b)| (a.to_string(), b.to_string())).chain(include.iter().cloned()) {
                if write_prop(ctx, res, &ns, &n, &mut found, None).await {
                    any = true;
                }
            }
            for (ns, n) in dead_names(res) {
                if write_prop(ctx, res, &ns, &n, &mut found, None).await {
                    any = true;
                }
            }
        }
        Want::Props(list) => {
            for e in list {
                if write_prop(ctx, res, &e.ns, &e.name, &mut found, Some(e)).await {
                    any = true;
                } else {
                    missing.push((e.ns.clone(), e.name.clone()));
                }
            }
        }
    }
    found.close(DAV, "x");
    if any {
        // Re-parse to move the props under our document (namespaces resolve).
        if let Ok(doc) = crate::xml::parse(found.finish().as_bytes()) {
            w.open(DAV, "propstat");
            w.open(DAV, "prop");
            for c in doc.elements() {
                w.element(c);
            }
            w.close(DAV, "prop");
            w.text_el(DAV, "status", &status_line(StatusCode::OK));
            w.close(DAV, "propstat");
        }
    }
    if !missing.is_empty() && !ctx.minimal {
        w.open(DAV, "propstat");
        w.open(DAV, "prop");
        for (ns, n) in &missing {
            w.empty(ns, n);
        }
        w.close(DAV, "prop");
        w.text_el(DAV, "status", &status_line(StatusCode::NOT_FOUND));
        w.close(DAV, "propstat");
    }
    if !any && (missing.is_empty() || ctx.minimal) {
        w.open(DAV, "propstat");
        w.empty(DAV, "prop");
        w.text_el(DAV, "status", &status_line(StatusCode::OK));
        w.close(DAV, "propstat");
    }
    w.close(DAV, "response");
}

pub fn multistatus() -> Writer {
    let mut w = Writer::new().prefix("D", DAV).prefix("C", CALDAV).prefix("CR", CARDDAV).prefix("CS", CS).prefix("A", APPLE);
    w.open(DAV, "multistatus");
    w
}

// Errors are axum responses, as in `jmap/rest.rs`.
#[allow(clippy::result_large_err)]
pub fn parse_want(body: &[u8]) -> Result<Want, Response> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(Want::All(vec![]));
    }
    let doc = crate::xml::parse(body).map_err(|_| empty(StatusCode::BAD_REQUEST))?;
    if !doc.is(DAV, "propfind") {
        return Err(empty(StatusCode::BAD_REQUEST));
    }
    let kinds = ["propname", "allprop", "prop"].iter().filter(|k| doc.child(DAV, k).is_some()).count();
    if kinds > 1 {
        return Err(empty(StatusCode::BAD_REQUEST));
    }
    if doc.child(DAV, "propname").is_some() {
        return Ok(Want::Names);
    }
    if doc.child(DAV, "allprop").is_some() {
        let inc = doc.child(DAV, "include").map(|i| i.elements().map(|e| (e.ns.clone(), e.name.clone())).collect()).unwrap_or_default();
        return Ok(Want::All(inc));
    }
    match doc.child(DAV, "prop") {
        Some(p) => Ok(Want::Props(p.elements().cloned().collect())),
        None => Err(empty(StatusCode::BAD_REQUEST)),
    }
}

/// Resolve a target to a resource.
pub async fn resolve(ctx: &Ctx, t: &Target) -> Result<Option<Res>> {
    Ok(match t {
        Target::Root => Some(Res::Root),
        Target::Principals => Some(Res::Principals),
        Target::Principal(u) => ctx.state.db.dav_principal(u).await?.map(Res::Principal),
        Target::Proxy(u, writes) => ctx.state.db.dav_principal(u).await?.map(|p| Res::Proxy(p, *writes)),
        Target::Group(id) => file_groups::by_id(&ctx.state, id).filter(|_| ctx.shares_files).map(Res::Group),
        // Answered on their own (invites.rs).
        Target::Notifications(..) => None,
        Target::SectionRoot(s) => Some(Res::SectionRoot(s.clone())),
        Target::Node(_, p) => directory::lookup(ctx, p).await?.map(Res::Node),
    })
}

async fn children(ctx: &Ctx, res: &Res, infinite: bool) -> Result<Vec<Res>> {
    let st = &ctx.state;
    let me = ctx.principal.clone();
    Ok(match res {
        Res::Root => {
            let mut v = vec![Res::Principals];
            for s in ["calendars", "addressbooks", "files"] {
                if let Some(n) = st.db.dav_node(me.id, s).await? {
                    v.push(Res::Node(n));
                }
            }
            v
        }
        Res::Principals => vec![Res::Principal(me)],
        Res::Principal(p) if p.id == ctx.me().id && proxy::on(st) => [false, true].map(|writes| Res::Proxy(p.clone(), writes)).into(),
        Res::SectionRoot(s) => st.db.dav_node(me.id, s).await?.map(Res::Node).into_iter().collect(),
        Res::Node(n) if directory::is_virtual(n) => directory::book(ctx).await?.map(|b| b.1).unwrap_or_default().into_iter().map(Res::Node).collect(),
        Res::Node(n) if ctx.share == Some(share::Access::List) => file_share::listed(ctx, n).await?.into_iter().map(Res::Node).collect(),
        // A sharee listing an owner's home sees only what's shared with them.
        Res::Node(n) if n.is_home() && ctx.me.is_some() => {
            let ids = share::visible_in_home(st, me.id, ctx.me().id, n.section()).await;
            let mut v: Vec<Node> = st.db.dav_children(me.id, &n.path).await?.into_iter().filter(|c| ids.contains(&c.id)).collect();
            order::sort(&mut v);
            v.into_iter().map(Res::Node).collect()
        }
        Res::Node(n) if n.collection => {
            if infinite {
                st.db.dav_subtree(me.id, &n.path).await?.into_iter().filter(|x| x.path != n.path).take(20_000).map(Res::Node).collect()
            } else {
                let mut v = st.db.dav_children(me.id, &n.path).await?;
                if order::is_ordered(n) {
                    order::sort(&mut v);
                }
                let mut v: Vec<Res> = v.into_iter().map(Res::Node).collect();
                if n.kind == "addressbook-home" {
                    if let Some((b, _)) = directory::book(ctx).await? {
                        v.push(Res::Node(b));
                    }
                }
                v
            }
        }
        _ => vec![],
    })
}

pub async fn propfind(ctx: &Ctx, t: &Target, h: &HeaderMap, body: &[u8]) -> Result<Response> {
    let want = match parse_want(body) {
        Ok(w) => w,
        Err(r) => return Ok(r),
    };
    let depth = header_str(h, "depth").unwrap_or("infinity").trim().to_ascii_lowercase();
    if !matches!(depth.as_str(), "0" | "1" | "infinity") {
        return Ok(empty(StatusCode::BAD_REQUEST));
    }
    // Depth: infinity is only allowed inside file storage (RFC 4918 9.1).
    let in_files = matches!(t, Target::Node(_, p) if p == "files" || p.starts_with("files/"));
    if depth == "infinity" && (!in_files || ctx.share == Some(share::Access::List)) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "propfind-finite-depth"));
    }
    // CALDAV:read-free-busy isn't DAV:read (RFC 4791 6.1.1): the events in
    // the calendar, and that there are any, aren't for its holder.
    let depth = if ctx.share == Some(share::Access::FreeBusy) { "0".to_string() } else { depth };
    let Some(res) = resolve(ctx, t).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    let mut w = multistatus();
    // RFC 8144 4: depth-noroot leaves out the collection itself.
    let noroot = depth != "0" && h.get_all("prefer").iter().filter_map(|v| v.to_str().ok()).any(|v| v.to_ascii_lowercase().contains("depth-noroot"));
    if !noroot {
        response(ctx, &res, &want, &mut w).await;
    }
    if depth != "0" {
        for c in children(ctx, &res, depth == "infinity").await? {
            response(ctx, &c, &want, &mut w).await;
        }
        if matches!(&res, Res::SectionRoot(s) if s == "files") {
            file_share::write_homes(ctx, &want, &mut w).await?;
        }
    }
    w.close(DAV, "multistatus");
    Ok(xml_response(StatusCode::MULTI_STATUS, w.finish()))
}

/// JMAP's isDefault is the inbox's schedule-default-calendar-URL: where a
/// change to it names another calendar, both changed there.
async fn note_default_calendar(ctx: &Ctx, inbox: &Node, props: &Map<String, Value>) -> Result<()> {
    let (old, new) = (inbox.props.get("default-calendar"), props.get("default-calendar"));
    if inbox.kind != "schedule-inbox" || old == new {
        return Ok(());
    }
    let cals: Vec<Node> = ctx.state.db.dav_children(ctx.principal.id, "calendars").await?.into_iter().filter(|c| c.collection && c.is_calendar() && takes_component(c, "VEVENT")).collect();
    let id = |v: Option<&Value>| pick_default(&cals, v.and_then(|v| v.as_str()), "calendars/default").map(|c| c.id);
    let (old, new) = (id(old), id(new));
    for c in cals.iter().filter(|c| old != new && (Some(c.id) == old || Some(c.id) == new)) {
        jmap_collection_updated(&ctx.state, ctx.principal.id, c).await;
    }
    Ok(())
}

pub async fn proppatch(ctx: &Ctx, t: &Target, h: &HeaderMap, body: &[u8]) -> Result<Response> {
    let Target::Node(user, path) = t else { return Ok(empty(StatusCode::FORBIDDEN)) };
    let Some(n) = ctx.state.db.dav_node(ctx.principal.id, path).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if let Some(r) = locks::check_write(ctx, user, path, h, false).await? {
        return Ok(r);
    }
    if let Some(r) = locks::check_resource(ctx, user, &n, h).await? {
        return Ok(r);
    }
    let doc = match crate::xml::parse(body) {
        Ok(d) if d.is(DAV, "propertyupdate") => d,
        _ => return Ok(empty(StatusCode::BAD_REQUEST)),
    };
    // Another's calendar, by a delegate who runs it (manage.rs).
    let delegate = ctx.me.as_ref().filter(|_| n.is_calendar());
    if delegate.is_some() && !manage::runs(ctx, &n).await {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"));
    }
    let own_before = match delegate {
        Some(me) => ctx.state.db.dav_user_props(me.id).await?.remove(&n.id).unwrap_or_default(),
        None => Map::new(),
    };
    let mut own = own_before.clone();
    let mut owners: Vec<(String, String)> = vec![];
    let mut props = n.props.clone();
    let mut results: Vec<(String, String, StatusCode)> = vec![];
    for op in doc.elements() {
        let set = op.is(DAV, "set");
        if !set && !op.is(DAV, "remove") {
            continue;
        }
        let Some(p) = op.child(DAV, "prop") else { continue };
        for e in p.elements() {
            if e.is(CALDAV, "schedule-default-calendar-URL") && n.kind == "schedule-inbox" {
                // Set to one of one's calendars (RFC 6638 9.2.1), or removed.
                let to = e.child(DAV, "href").map(|h| h.text()).and_then(|h| target(h.trim()));
                match (set, to) {
                    (false, _) => {
                        props.remove("default-calendar");
                        results.push((e.ns.clone(), e.name.clone(), StatusCode::OK));
                    }
                    (true, Some(Target::Node(u, cp))) if u == ctx.principal.username && ctx.state.db.dav_node(ctx.principal.id, &cp).await?.is_some_and(|c| c.is_calendar()) => {
                        props.insert("default-calendar".into(), json!(cp));
                        results.push((e.ns.clone(), e.name.clone(), StatusCode::OK));
                    }
                    _ => results.push((e.ns.clone(), e.name.clone(), StatusCode::CONFLICT)),
                }
                continue;
            }
            if delegate.is_some() && !protected(&e.ns, &e.name) {
                match manage::setting(&e.ns, &e.name) {
                    manage::Setting::Shared => {
                        if set && manage::is_own_echoed(&own_before, e) {
                            results.push((e.ns.clone(), e.name.clone(), StatusCode::OK));
                            continue;
                        }
                        manage::drop_own(&mut own, e);
                    }
                    manage::Setting::Own(key) => {
                        if set {
                            own.insert(key.into(), json!(e.text()));
                        } else {
                            own.remove(key);
                        }
                        results.push((e.ns.clone(), e.name.clone(), StatusCode::OK));
                        continue;
                    }
                    manage::Setting::Owners => {
                        owners.push((e.ns.clone(), e.name.clone()));
                        results.push((e.ns.clone(), e.name.clone(), StatusCode::FORBIDDEN));
                        continue;
                    }
                }
            }
            if set {
                if e.is(CALDAV, "supported-calendar-component-set") || protected(&e.ns, &e.name) {
                    results.push((e.ns.clone(), e.name.clone(), StatusCode::FORBIDDEN));
                    continue;
                }
                let failed = apply_set(&n.kind, &mut props, &[e.in_lang(&[p, op, &doc])]);
                results.push((e.ns.clone(), e.name.clone(), if failed.is_empty() { StatusCode::OK } else { StatusCode::FORBIDDEN }));
            } else {
                if protected(&e.ns, &e.name) {
                    results.push((e.ns.clone(), e.name.clone(), StatusCode::FORBIDDEN));
                    continue;
                }
                if let Some(k) = writable(&e.ns, &e.name) {
                    props.remove(k);
                    match k {
                        "transp" => {
                            props.remove(ATTENDING_KEY);
                        }
                        // RFC 7809: the zone by name goes with the VTIMEZONE.
                        "timezone" | "timezone_id" => {
                            props.remove("timezone");
                            props.remove("timezone_id");
                        }
                        _ => {}
                    }
                    // A default alarm may still be held as a dead property.
                    props.remove(&dead_key(&e.ns, &e.name));
                } else {
                    props.remove(&dead_key(&e.ns, &e.name));
                }
                results.push((e.ns.clone(), e.name.clone(), StatusCode::OK));
            }
        }
    }
    let failed = results.iter().any(|r| r.2 != StatusCode::OK);
    if !failed {
        note_default_calendar(ctx, &n, &props).await?;
    }
    if let Some(me) = delegate.filter(|_| !failed) {
        if own != own_before {
            manage::set_own(ctx, me, &n, &own).await?;
        }
        if props != n.props {
            manage::note(&ctx.state, &ctx.principal.username, &me.username, "changed the settings of");
        }
    }
    // A delegate's own choices alone change nothing of the owner's.
    if !failed && (delegate.is_none() || props != n.props) {
        ctx.state.db.dav_set_props(n.id, &props).await?;
        if n.collection {
            let _ = ctx.state.db.dav_change(n.id, "", false).await;
            // JMAP clients see the calendar's or address book's new properties.
            jmap_collection_updated(&ctx.state, ctx.principal.id, &n).await;
            refresh_if_alarms_changed(ctx, &n, &props).await?;
        } else {
            record_change(&ctx.state, ctx.principal.id, path, false).await;
        }
    }
    if !failed && ctx.minimal {
        // RFC 8144 3.1: success needs no details.
        return Ok(empty(StatusCode::OK));
    }
    let mut w = multistatus();
    w.open(DAV, "response");
    w.text_el(DAV, "href", &href_node(user, &n.path, n.collection));
    for (ns, name, code) in results {
        // RFC 4918 9.2: all or nothing; the rest fail with 424.
        let code = if failed && code == StatusCode::OK { StatusCode::FAILED_DEPENDENCY } else { code };
        w.open(DAV, "propstat");
        w.open(DAV, "prop");
        w.empty(&ns, &name);
        w.close(DAV, "prop");
        w.text_el(DAV, "status", &status_line(code));
        if code == StatusCode::FORBIDDEN {
            w.open(DAV, "error");
            w.empty(DAV, if owners.contains(&(ns, name)) { "need-privileges" } else { "cannot-modify-protected-property" });
            w.close(DAV, "error");
        }
        w.close(DAV, "propstat");
    }
    w.close(DAV, "response");
    w.close(DAV, "multistatus");
    Ok(xml_response(StatusCode::MULTI_STATUS, w.finish()))
}
