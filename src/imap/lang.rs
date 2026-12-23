//! IMAP LANGUAGE (RFC 5255 3): the human-readable text of tagged replies
//! in the language a client asks for. Response codes (`[NONEXISTENT]` …)
//! never change; only the words after them are translated, and anything
//! not in the catalog stays in English (`i-default`).
use std::borrow::Cow;

/// The languages offered, `en` first (the default).
pub const LANGUAGES: [&str; 4] = ["en", "de", "fr", "es"];

/// The best offered language for a requested tag (`de-AT` -> `de`), or
/// `en` for `default`/`i-default`.
pub fn pick(tag: &str) -> Option<&'static str> {
    let t = tag.trim().to_ascii_lowercase();
    if t == "default" || t == "i-default" {
        return Some("en");
    }
    let primary = t.split(['-', '_']).next().unwrap_or("");
    LANGUAGES.iter().copied().find(|l| *l == t || *l == primary)
}

/// (English, German, French, Spanish).
const CATALOG: &[(&str, &str, &str, &str)] = &[
    ("Logged in", "Angemeldet", "Connecté", "Sesión iniciada"),
    ("Logout completed.", "Abmeldung abgeschlossen.", "Déconnexion terminée.", "Sesión cerrada."),
    ("Authentication failed.", "Anmeldung fehlgeschlagen.", "Échec de l'authentification.", "Error de autenticación."),
    ("Mailbox doesn't exist.", "Postfach existiert nicht.", "La boîte aux lettres n'existe pas.", "El buzón no existe."),
    ("Mailbox already exists.", "Postfach existiert bereits.", "La boîte aux lettres existe déjà.", "El buzón ya existe."),
    ("No mailbox selected.", "Kein Postfach ausgewählt.", "Aucune boîte aux lettres sélectionnée.", "Ningún buzón seleccionado."),
    ("Please log in first.", "Bitte zuerst anmelden.", "Veuillez d'abord vous connecter.", "Inicie sesión primero."),
    ("Select completed.", "Auswahl abgeschlossen.", "Sélection terminée.", "Selección completada."),
    ("Examine completed.", "Ansicht abgeschlossen.", "Examen terminé.", "Examen completado."),
    ("Fetch completed.", "Abruf abgeschlossen.", "Récupération terminée.", "Obtención completada."),
    ("Store completed.", "Speichern abgeschlossen.", "Enregistrement terminé.", "Almacenamiento completado."),
    ("Search completed.", "Suche abgeschlossen.", "Recherche terminée.", "Búsqueda completada."),
    ("Sort completed.", "Sortierung abgeschlossen.", "Tri terminé.", "Ordenación completada."),
    ("Copy completed.", "Kopieren abgeschlossen.", "Copie terminée.", "Copia completada."),
    ("Move completed.", "Verschieben abgeschlossen.", "Déplacement terminé.", "Movimiento completado."),
    ("Snooze completed.", "Zurückstellen abgeschlossen.", "Report terminé.", "Posposición completada."),
    ("Append completed.", "Hinzufügen abgeschlossen.", "Ajout terminé.", "Adición completada."),
    ("Expunge completed.", "Löschen abgeschlossen.", "Suppression terminée.", "Eliminación completada."),
    ("Close completed.", "Schließen abgeschlossen.", "Fermeture terminée.", "Cierre completado."),
    ("Create completed.", "Anlegen abgeschlossen.", "Création terminée.", "Creación completada."),
    ("Delete completed.", "Löschen abgeschlossen.", "Suppression terminée.", "Borrado completado."),
    ("Rename completed.", "Umbenennen abgeschlossen.", "Renommage terminé.", "Cambio de nombre completado."),
    ("List completed.", "Auflistung abgeschlossen.", "Liste terminée.", "Lista completada."),
    ("Lsub completed.", "Auflistung abgeschlossen.", "Liste terminée.", "Lista completada."),
    ("Status completed.", "Status abgeschlossen.", "Statut terminé.", "Estado completado."),
    ("Idle completed.", "Warten beendet.", "Attente terminée.", "Espera completada."),
    ("NOOP completed.", "NOOP abgeschlossen.", "NOOP terminé.", "NOOP completado."),
    ("Capability completed.", "Fähigkeiten aufgelistet.", "Capacités listées.", "Capacidades listadas."),
    ("Quota exceeded.", "Speicherplatz überschritten.", "Quota dépassé.", "Cuota superada."),
    ("Mailbox is read-only.", "Postfach ist schreibgeschützt.", "La boîte aux lettres est en lecture seule.", "El buzón es de solo lectura."),
    ("Try again later.", "Bitte später erneut versuchen.", "Réessayez plus tard.", "Inténtelo más tarde."),
    ("Message too large.", "Nachricht zu groß.", "Message trop volumineux.", "Mensaje demasiado grande."),
    ("Too many open sessions for this account.", "Zu viele offene Sitzungen für dieses Konto.", "Trop de sessions ouvertes pour ce compte.", "Demasiadas sesiones abiertas para esta cuenta."),
    ("Account disabled.", "Konto deaktiviert.", "Compte désactivé.", "Cuenta desactivada."),
    (
        "Plaintext authentication disallowed on non-secure connections.",
        "Anmeldung im Klartext über unverschlüsselte Verbindungen nicht erlaubt.",
        "Authentification en clair interdite sur une connexion non sécurisée.",
        "Autenticación en texto plano no permitida en conexiones no seguras.",
    ),
    (
        "Internal error occurred. Refer to server log for more information.",
        "Interner Fehler. Einzelheiten stehen im Serverprotokoll.",
        "Erreur interne. Consultez le journal du serveur.",
        "Error interno. Consulte el registro del servidor.",
    ),
    ("Unauthenticate completed.", "Abmeldung abgeschlossen; Verbindung bleibt offen.", "Déconnexion terminée ; la connexion reste ouverte.", "Sesión cerrada; la conexión sigue abierta."),
    ("Language changed.", "Sprache geändert.", "Langue changée.", "Idioma cambiado."),
    ("Comparator changed.", "Vergleichsfunktion geändert.", "Comparateur changé.", "Comparador cambiado."),
    ("This mailbox is on another server.", "Dieses Postfach liegt auf einem anderen Server.", "Cette boîte aux lettres est sur un autre serveur.", "Este buzón está en otro servidor."),
    ("This account is on another server.", "Dieses Konto liegt auf einem anderen Server.", "Ce compte est sur un autre serveur.", "Esta cuenta está en otro servidor."),
    ("You may not read this mailbox.", "Sie dürfen dieses Postfach nicht lesen.", "Vous ne pouvez pas lire cette boîte aux lettres.", "No puede leer este buzón."),
    ("Unknown command.", "Unbekannter Befehl.", "Commande inconnue.", "Comando desconocido."),
];

/// `text` (a tagged reply's text after the status) in `lang`: a leading
/// `[CODE ...]` is kept as it is.
pub fn tr<'a>(lang: &str, text: &'a str) -> Cow<'a, str> {
    if lang == "en" {
        return Cow::Borrowed(text);
    }
    let (code, rest) = match text.strip_prefix('[').and_then(|t| t.find("] ").map(|i| i + 1)) {
        Some(end) => (&text[..end + 1], &text[end + 2..]),
        None => ("", text),
    };
    let Some(row) = CATALOG.iter().find(|r| r.0 == rest) else { return Cow::Borrowed(text) };
    let out = match lang {
        "de" => row.1,
        "fr" => row.2,
        "es" => row.3,
        _ => return Cow::Borrowed(text),
    };
    Cow::Owned(if code.is_empty() { out.to_string() } else { format!("{code} {out}") })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn languages() {
        assert_eq!(pick("de-AT"), Some("de"));
        assert_eq!(pick("i-default"), Some("en"));
        assert_eq!(pick("ja"), None);
        assert_eq!(tr("de", "[NONEXISTENT] Mailbox doesn't exist."), "[NONEXISTENT] Postfach existiert nicht.");
        assert_eq!(tr("fr", "Fetch completed."), "Récupération terminée.");
        assert_eq!(tr("es", "Something else."), "Something else.");
        assert_eq!(tr("en", "Fetch completed."), "Fetch completed.");
    }
}
