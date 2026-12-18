//! Règle anti-compromission F19 : le README dit précisément contre quoi l'application protège et contre
//! quoi non, et ne prétend jamais être « inviolable ».

const README: &str = include_str!("../../README.md");

#[test]
fn readme_states_what_is_and_is_not_protected() {
    assert!(README.contains("## Contre quoi l'application protège"));
    assert!(README.contains("## Contre quoi elle ne protège pas"));
    for item in [
        "Téléphone déjà compromis",
        "Vos contacts",
        "Adversaire global",
        "Relais hostile",
        "audit de sécurité externe",
    ] {
        assert!(README.contains(item), "point manquant : {item}");
    }
}

#[test]
fn readme_never_claims_to_be_unbreakable() {
    let lower = README.to_lowercase();
    for word in [
        "inviolable",
        "incassable",
        "100 % sûr",
        "100% sûr",
        "unbreakable",
    ] {
        assert!(!lower.contains(word), "promesse interdite : {word}");
    }
}
