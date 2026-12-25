//! The certificate revocation list a node is sent: `/etc/certs/ca.crl`, which the node's services
//! read to refuse a certificate the CA has revoked. What arrives is checked here before it is staged,
//! because a service that reads a bad list refuses every client: a list must be signed by a CA under
//! this node's trust bundle, be valid now, and never be older than the one the node has.
//!
//! The input is PEM: one to four lists (a service that checks one list for every CA in a chain needs
//! more than one), and the certificates of the CAs that made them, where the trust bundle does not
//! hold them. Only the lists are kept: a certificate in the file a service reads would be trusted.

use ca_pki::crl::Crl;
use ca_pki::x509::Cert;

/// Largest input. An entry takes about 50 bytes, so this is some 5000 revoked certificates that
/// have not expired yet.
pub const CAP: u64 = 262_144;
const MAX_LISTS: usize = 4;
const MAX_CERTS: usize = 16;

/// The lists of a PEM text; whatever else it holds is skipped.
pub fn lists_of(text: &str) -> Vec<Crl> {
    ca_pki::pem::parse(text)
        .into_iter()
        .filter(|b| b.label == ca_pki::crl::PEM_LABEL)
        .filter_map(|b| Crl::from_der(b.der))
        .collect()
}

/// The lists as the file the services read.
pub fn file_of(lists: &[Crl]) -> String {
    lists.iter().map(Crl::to_pem).collect()
}

/// What `hello` says of the lists on the node: their numbers, in order, and the first time one of
/// them ends. None when there is no list, or one without a number or an end.
pub fn facts(lists: &[Crl]) -> Option<(String, i64)> {
    let numbers: Option<Vec<String>> = lists
        .iter()
        .map(|l| l.number().map(|n| n.to_string()))
        .collect();
    let ends: Option<Vec<i64>> = lists.iter().map(Crl::next_update).collect();
    Some((numbers?.join(","), ends?.into_iter().min()?))
}

/// The lists of `input`, if a node with this trust bundle, holding the lists `have`, may use them at
/// `now`. Err says why not.
pub fn check(input: &[u8], bundle: &[Cert], have: &[Crl], now: i64) -> Result<Vec<Crl>, String> {
    let text = String::from_utf8_lossy(input);
    let blocks = ca_pki::pem::parse(&text);
    let (mut lists, mut certs) = (Vec::new(), Vec::new());
    let unreadable = || "the input holds something that is not a revocation list or a certificate";
    if blocks.len() != text.matches("-----BEGIN ").count() {
        return Err(unreadable().into());
    }
    for b in blocks {
        if b.label == ca_pki::crl::PEM_LABEL {
            lists.push(Crl::from_der(b.der).ok_or_else(unreadable)?);
        } else if b.label == "CERTIFICATE" {
            certs.push(Cert::from_der(b.der).ok_or_else(unreadable)?);
        } else {
            return Err(unreadable().into());
        }
    }
    if !(1..=MAX_LISTS).contains(&lists.len()) || certs.len() > MAX_CERTS {
        return Err(format!(
            "the input must hold 1-{MAX_LISTS} revocation lists and at most {MAX_CERTS} certificates"
        ));
    }
    let mut makers: Vec<&Cert> = Vec::new();
    for l in &lists {
        let maker = check_one(l, bundle, &certs, have, now)?;
        if makers.iter().any(|m| m.spki_der() == maker.spki_der()) {
            return Err(format!("two revocation lists of one CA: {}", l.issuer()));
        }
        makers.push(maker);
    }
    Ok(lists)
}

/// One list; the certificate of the CA that made it.
fn check_one<'a>(
    l: &Crl,
    bundle: &'a [Cert],
    certs: &'a [Cert],
    have: &[Crl],
    now: i64,
) -> Result<&'a Cert, String> {
    let from = l.issuer();
    let Some(maker) = bundle.iter().chain(certs).find(|c| l.signed_by(c)) else {
        return Err(format!(
            "the revocation list is not signed by a CA this node knows ({from})"
        ));
    };
    if !maker.is_ca() || ca_pki::x509::verify_chain_with(maker, certs, bundle, now).is_err() {
        return Err(format!(
            "the CA that signed the revocation list does not chain to the trust bundle ({from})"
        ));
    }
    if !maker.may_sign_lists() {
        return Err(format!(
            "the certificate of the CA that signed the revocation list does not allow it to sign one (no cRLSign), so a service would refuse every client ({from})"
        ));
    }
    if l.this_update() > now {
        return Err(format!(
            "the revocation list is dated in the future, by {} s: check the clocks of this node and of the control plane",
            l.this_update() - now
        ));
    }
    if l.next_update().is_none_or(|t| t <= now) {
        return Err("the revocation list has expired".into());
    }
    let Some(number) = l.number() else {
        return Err("the revocation list has no number".into());
    };
    // the same CA's list that is here already: never back to an older one, which would let a revoked
    // certificate in again. The very same list again is fine: a push may be repeated
    for old in have.iter().filter(|o| o.signed_by(maker)) {
        let had = old.number().unwrap_or(0);
        if number < had || (number == had && old.der() != l.der()) {
            return Err(format!(
                "this node has a newer revocation list: number {had}, and was sent number {number}"
            ));
        }
    }
    Ok(maker)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ca_pki::crl::{CrlSpec, RevokedSpec, issue_crl};
    use ca_pki::issue::{CaSpec, Issuer, cert_pem, issue_ca};
    use ca_pki::keys::{KeyType, PrivateKey};

    const NOW: i64 = 1_800_000_000;

    struct Ca {
        issuer: Issuer,
        cert: Cert,
        pem: String,
    }

    fn ca(name: &str, parent: Option<&Issuer>) -> Ca {
        let key = PrivateKey::generate(KeyType::EcP256).unwrap();
        let spec = CaSpec {
            organization: "Test".into(),
            common_name: name.into(),
            path_len: u8::from(parent.is_none()),
            not_before: 1_700_000_000,
            not_after: 1_900_000_000,
            serial: None,
        };
        let pem = cert_pem(&issue_ca(parent, &key, &spec).unwrap());
        Ca {
            issuer: Issuer::new(&pem, key).unwrap(),
            cert: Cert::first_pem(&pem).unwrap(),
            pem,
        }
    }

    fn list_at(by: &Ca, number: u64, from: i64, to: i64) -> String {
        let spec = CrlSpec {
            number,
            this_update: from,
            next_update: to,
            revoked: vec![RevokedSpec {
                serial: vec![7],
                at: from,
            }],
        };
        ca_pki::crl::crl_pem(&issue_crl(&by.issuer, &spec).unwrap())
    }

    fn list(by: &Ca, number: u64) -> String {
        list_at(by, number, NOW - 60, NOW + 86_400)
    }

    fn try_it(input: &str, bundle: &Ca, have: &str) -> Result<Vec<Crl>, String> {
        check(
            input.as_bytes(),
            std::slice::from_ref(&bundle.cert),
            &lists_of(have),
            NOW,
        )
    }

    fn refused(input: &str, bundle: &Ca, have: &str, why: &str) {
        let e = try_it(input, bundle, have).unwrap_err();
        assert!(e.contains(why), "{e:?} does not say {why:?}");
    }

    #[test]
    fn a_list_of_the_root_or_of_an_intermediate_under_it_is_taken_and_only_the_lists_are_kept() {
        let root = ca("Root", None);
        let inter = ca("Inter", Some(&root.issuer));
        assert_eq!(try_it(&list(&root, 5), &root, "").unwrap().len(), 1);
        // the intermediate is not in the trust bundle: its certificate comes along
        refused(
            &list(&inter, 5),
            &root,
            "",
            "not signed by a CA this node knows",
        );
        let both = format!("{}{}{}", list(&inter, 5), list(&root, 9), inter.pem);
        let got = try_it(&both, &root, "").unwrap();
        assert_eq!(facts(&got), Some(("5,9".into(), NOW + 86_400)));
        let file = file_of(&got);
        assert!(!file.contains("CERTIFICATE") && lists_of(&file).len() == 2);
    }

    #[test]
    fn a_list_of_a_ca_that_does_not_chain_is_refused_even_with_its_certificate() {
        let (root, other) = (ca("Root", None), ca("Root", None));
        let theirs = ca("Inter", Some(&other.issuer));
        let why = "does not chain to the trust bundle";
        refused(&format!("{}{}", list(&other, 5), other.pem), &root, "", why);
        refused(
            &format!("{}{}", list(&theirs, 5), theirs.pem),
            &root,
            "",
            why,
        );
    }

    #[test]
    fn the_dates_must_hold_now() {
        let root = ca("Root", None);
        let at = |from, to| list_at(&root, 5, from, to);
        refused(&at(NOW + 30, NOW + 90), &root, "", "in the future, by 30 s");
        refused(&at(NOW - 90, NOW), &root, "", "has expired");
        assert!(try_it(&at(NOW, NOW + 1), &root, "").is_ok());
    }

    #[test]
    fn never_back_to_an_older_list_of_the_same_ca() {
        let (root, other) = (ca("Root", None), ca("Root", None));
        let have = list(&root, 5);
        assert!(try_it(&list(&root, 6), &root, &have).is_ok());
        assert!(try_it(&have, &root, &have).is_ok(), "the same one again");
        refused(
            &list(&root, 4),
            &root,
            &have,
            "newer revocation list: number 5",
        );
        // the same number on another list
        let twin = list_at(&root, 5, NOW - 30, NOW + 86_400);
        refused(&twin, &root, &have, "newer revocation list");
        // another CA's list, or a damaged file, says nothing about this CA's numbers
        assert!(try_it(&list(&root, 4), &root, &list(&other, 9)).is_ok());
        assert!(try_it(&list(&root, 4), &root, "junk").is_ok());
    }

    #[test]
    fn what_is_not_lists_and_certificates_is_refused() {
        let root = ca("Root", None);
        let l = list(&root, 5);
        let junk = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        refused(
            &format!("{l}{junk}"),
            &root,
            "",
            "not a revocation list or a certificate",
        );
        let cut = l.get(..l.len() / 2).unwrap();
        refused(cut, &root, "", "not a revocation list or a certificate");
        refused("", &root, "", "must hold 1-4 revocation lists");
        refused(&root.pem, &root, "", "must hold 1-4 revocation lists");
        refused(&l.repeat(5), &root, "", "must hold 1-4 revocation lists");
        refused(
            &format!("{l}{}", list(&root, 6)),
            &root,
            "",
            "two revocation lists of one CA",
        );
    }

    #[test]
    fn the_facts_need_a_number_and_an_end_on_every_list() {
        assert_eq!(facts(&[]), None);
    }
}
