// ======================================
// BDK SERVICES - GESTION DES MOTS DE PASSE
// ======================================

function togglePassword(inputId, button) {

    const passwordInput = document.getElementById(inputId);

    if (!passwordInput) {
        console.error("Champ mot de passe introuvable :", inputId);
        return;
    }

    if (passwordInput.type === "password") {

        passwordInput.type = "text";
        button.textContent = "Masquer";

    } else {

        passwordInput.type = "password";
        button.textContent = "Afficher";

    }
}
