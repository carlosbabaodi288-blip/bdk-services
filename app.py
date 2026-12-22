import os
import smtplib
import secrets

from email.message import EmailMessage

from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, session
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from itsdangerous import URLSafeTimedSerializer, SignatureExpired, BadSignature

import psycopg2
from psycopg2.extras import RealDictCursor


# ==========================================
# CONFIGURATION BDK SERVICES
# ==========================================

app = Flask(__name__)

app.secret_key = os.environ.get(
    "BDK_SECRET_KEY",
    secrets.token_hex(32)
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()

serializer = URLSafeTimedSerializer(app.secret_key)


# ==========================================
# BASE DE DONNEES (POSTGRESQL)
# ==========================================

def get_db():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL n'est pas définie.")

    # Certains hébergeurs fournissent postgres:// au lieu de postgresql://
    dsn = DATABASE_URL.replace("postgres://", "postgresql://", 1)

    conn = psycopg2.connect(dsn, cursor_factory=RealDictCursor)
    return conn


def init_db():
    if not DATABASE_URL:
        return

    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS clients (
            id SERIAL PRIMARY KEY,
            nom TEXT NOT NULL,
            telephone TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            date_inscription TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS avis (
            id SERIAL PRIMARY KEY,
            client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
            note INTEGER NOT NULL,
            commentaire TEXT NOT NULL,
            date_avis TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS prestations (
            id SERIAL PRIMARY KEY,
            nom TEXT NOT NULL,
            description TEXT,
            prix TEXT,
            actif INTEGER DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS demandes (
            id SERIAL PRIMARY KEY,
            client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
            prestation TEXT NOT NULL,
            details TEXT,
            statut TEXT DEFAULT 'En attente',
            date_demande TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS publications (
            id SERIAL PRIMARY KEY,
            titre TEXT NOT NULL,
            contenu TEXT NOT NULL,
            date_publication TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    conn.commit()
    cur.close()
    conn.close()


init_db()


# ==========================================
# VERIFICATIONS
# ==========================================

def client_connecte():
    return "client_id" in session


def administrateur_connecte():
    return session.get("role") == "admin"


def envoyer_email(destinataire, sujet, contenu):
    smtp_user = os.environ.get("BDK_EMAIL")
    smtp_password = os.environ.get("BDK_EMAIL_PASSWORD")

    if not smtp_user or not smtp_password:
        return False

    message = EmailMessage()
    message["Subject"] = sujet
    message["From"] = smtp_user
    message["To"] = destinataire
    message.set_content(contenu)

    try:
        with smtplib.SMTP("smtp.gmail.com", 587) as serveur:
            serveur.starttls()
            serveur.login(smtp_user, smtp_password)
            serveur.send_message(message)

        return True

    except Exception:
        app.logger.exception("Erreur lors de l'envoi du mail")
        return False


# ==========================================
# ACCUEIL
# ==========================================

@app.route("/")
def accueil():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        SELECT * FROM prestations
        WHERE actif = 1
        ORDER BY id DESC
    """)
    prestations = cur.fetchall()

    cur.execute("""
        SELECT * FROM publications
        ORDER BY id DESC
        LIMIT 10
    """)
    publications = cur.fetchall()

    cur.close()
    conn.close()

    return render_template(
        "index.html",
        prestations=prestations,
        publications=publications
    )


# ==========================================
# INSCRIPTION
# ==========================================

@app.route("/inscription", methods=["POST"])
def inscription():
    nom = request.form.get("nom", "").strip()
    telephone = request.form.get("telephone", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    if not all([nom, telephone, email, password]):
        flash("Veuillez remplir tous les champs.", "error")
        return redirect(url_for("accueil"))

    if len(password) < 8:
        flash("Le mot de passe doit contenir au moins 8 caractères.", "error")
        return redirect(url_for("accueil"))

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("""
            INSERT INTO clients (nom, telephone, email, password_hash)
            VALUES (%s, %s, %s, %s)
        """, (
            nom,
            telephone,
            email,
            generate_password_hash(password)
        ))
        conn.commit()
        flash("Votre compte a été créé avec succès.", "success")

    except psycopg2.IntegrityError:
        conn.rollback()
        flash("Cette adresse e-mail possède déjà un compte.", "error")

    finally:
        cur.close()
        conn.close()

    return redirect(url_for("accueil"))


# ==========================================
# CONNEXION CLIENT
# ==========================================

@app.route("/connexion", methods=["POST"])
def connexion():
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        "SELECT * FROM clients WHERE email = %s",
        (email,)
    )
    client = cur.fetchone()

    cur.close()
    conn.close()

    if client and check_password_hash(client["password_hash"], password):
        session.clear()
        session["client_id"] = client["id"]
        session["client_nom"] = client["nom"]
        session["role"] = "client"

        return redirect(url_for("espace_client"))

    flash("Adresse e-mail ou mot de passe incorrect.", "error")
    return redirect(url_for("accueil"))


# ==========================================
# ESPACE CLIENT
# ==========================================

@app.route("/mon-espace")
def espace_client():
    if not client_connecte():
        return redirect(url_for("accueil"))

    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        SELECT * FROM demandes
        WHERE client_id = %s
        ORDER BY id DESC
    """, (session["client_id"],))
    demandes = cur.fetchall()

    cur.execute("""
        SELECT * FROM avis
        WHERE client_id = %s
        ORDER BY id DESC
    """, (session["client_id"],))
    avis = cur.fetchall()

    cur.close()
    conn.close()

    return render_template(
        "dashboard.html",
        demandes=demandes,
        avis=avis
    )


# ==========================================
# DEMANDE DE PRESTATION
# ==========================================

@app.route("/demande", methods=["POST"])
def demande():
    if not client_connecte():
        return redirect(url_for("accueil"))

    prestation = request.form.get("prestation", "").strip()
    details = request.form.get("details", "").strip()

    if not prestation:
        flash("Veuillez choisir une prestation.", "error")
        return redirect(url_for("espace_client"))

    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        INSERT INTO demandes (client_id, prestation, details)
        VALUES (%s, %s, %s)
    """, (session["client_id"], prestation, details))

    conn.commit()
    cur.close()
    conn.close()

    flash("Votre demande a bien été envoyée.", "success")
    return redirect(url_for("espace_client"))


# ==========================================
# COMMENTAIRES ET EVALUATIONS
# ==========================================

@app.route("/donner-avis", methods=["POST"])
def donner_avis():
    if not client_connecte():
        return redirect(url_for("accueil"))

    try:
        note = int(request.form.get("note", 0))
    except ValueError:
        note = 0

    commentaire = request.form.get("commentaire", "").strip()

    if note < 1 or note > 5 or not commentaire:
        flash("Veuillez donner une note et un commentaire.", "error")
        return redirect(url_for("espace_client"))

    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        INSERT INTO avis (client_id, note, commentaire)
        VALUES (%s, %s, %s)
    """, (session["client_id"], note, commentaire))

    conn.commit()
    cur.close()
    conn.close()

    flash("Merci pour votre appréciation !", "success")
    return redirect(url_for("espace_client"))


# ==========================================
# MOT DE PASSE OUBLIE
# ==========================================

@app.route("/mot-de-passe-oublie", methods=["POST"])
def mot_de_passe_oublie():
    email = request.form.get("email", "").strip().lower()

    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        "SELECT id, email FROM clients WHERE email = %s",
        (email,)
    )
    client = cur.fetchone()

    cur.close()
    conn.close()

    if client:
        token = serializer.dumps(email, salt="recuperation-bdk")
        lien = url_for("reinitialiser_mot_de_passe", token=token, _external=True)

        envoyer_email(
            email,
            "Réinitialisation de votre mot de passe BDK SERVICES",
            f"Pour choisir un nouveau mot de passe, ouvrez ce lien : {lien}\n\n"
            "Ce lien expire après 30 minutes."
        )

    flash(
        "Si cette adresse possède un compte, un lien de récupération lui sera envoyé.",
        "success"
    )
    return redirect(url_for("accueil"))


# ==========================================
# NOUVEAU MOT DE PASSE
# ==========================================

@app.route("/reinitialiser/<token>", methods=["GET", "POST"])
def reinitialiser_mot_de_passe(token):
    try:
        email = serializer.loads(
            token,
            salt="recuperation-bdk",
            max_age=1800
        )
    except (SignatureExpired, BadSignature):
        flash("Ce lien est invalide ou a expiré.", "error")
        return redirect(url_for("accueil"))

    if request.method == "POST":
        password = request.form.get("password", "")

        if len(password) < 8:
            flash("Le mot de passe doit contenir 8 caractères minimum.", "error")
            return redirect(request.url)

        conn = get_db()
        cur = conn.cursor()

        cur.execute("""
            UPDATE clients
            SET password_hash = %s
            WHERE email = %s
        """, (generate_password_hash(password), email))

        conn.commit()
        cur.close()
        conn.close()

        flash("Votre nouveau mot de passe a été enregistré.", "success")
        return redirect(url_for("accueil"))

    return render_template("reset_password.html")


# ==========================================
# CONNEXION ADMINISTRATEUR
# ==========================================

@app.route("/administration", methods=["GET", "POST"])
def administration():
    if request.method == "POST":
        username = os.environ.get("BDK_ADMIN_USER")
        password_hash = os.environ.get("BDK_ADMIN_PASSWORD_HASH")

        entered_user = request.form.get("username", "").strip()
        entered_password = request.form.get("password", "")

        if not username or not password_hash:
            flash(
                "Configuration administrateur manquante (BDK_ADMIN_USER / BDK_ADMIN_PASSWORD_HASH).",
                "error"
            )
            return render_template("admin.html", connexion_admin=True)

        if entered_user == username and check_password_hash(password_hash, entered_password):
            session.clear()
            session["role"] = "admin"
            return redirect(url_for("tableau_de_bord"))

        flash("Identifiants administrateur incorrects.", "error")

    return render_template("admin.html", connexion_admin=True)


# ==========================================
# TABLEAU DE BORD ADMINISTRATEUR
# ==========================================

@app.route("/tableau-de-bord")
def tableau_de_bord():
    if not administrateur_connecte():
        return redirect(url_for("administration"))

    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        SELECT id, nom, telephone, email, date_inscription
        FROM clients
        ORDER BY id DESC
    """)
    clients = cur.fetchall()

    cur.execute("""
        SELECT avis.*, clients.nom
        FROM avis
        JOIN clients ON avis.client_id = clients.id
        ORDER BY avis.id DESC
    """)
    avis = cur.fetchall()

    cur.execute("""
        SELECT demandes.*, clients.nom
        FROM demandes
        JOIN clients ON demandes.client_id = clients.id
        ORDER BY demandes.id DESC
    """)
    demandes = cur.fetchall()

    cur.execute("""
        SELECT * FROM publications
        ORDER BY id DESC
    """)
    publications = cur.fetchall()

    cur.execute("SELECT COUNT(*) AS total FROM clients")
    total_clients = cur.fetchone()["total"]

    cur.execute("SELECT COUNT(*) AS total FROM avis")
    total_avis = cur.fetchone()["total"]

    cur.execute("SELECT COUNT(*) AS total FROM demandes")
    total_demandes = cur.fetchone()["total"]

    cur.close()
    conn.close()

    return render_template(
        "admin.html",
        connexion_admin=False,
        clients=clients,
        avis=avis,
        demandes=demandes,
        publications=publications,
        total_clients=total_clients,
        total_avis=total_avis,
        total_demandes=total_demandes
    )


# ==========================================
# AJOUTER UNE PUBLICATION
# ==========================================

@app.route("/publier", methods=["POST"])
def publier():
    if not administrateur_connecte():
        return redirect(url_for("administration"))

    titre = request.form.get("titre", "").strip()
    contenu = request.form.get("contenu", "").strip()

    if titre and contenu:
        conn = get_db()
        cur = conn.cursor()

        cur.execute("""
            INSERT INTO publications (titre, contenu)
            VALUES (%s, %s)
        """, (titre, contenu))

        conn.commit()
        cur.close()
        conn.close()

        flash("Publication ajoutée avec succès.", "success")

    return redirect(url_for("tableau_de_bord"))


# ==========================================
# DECONNEXION
# ==========================================

@app.route("/deconnexion")
def deconnexion():
    session.clear()
    flash("Vous avez été déconnecté.", "success")
    return redirect(url_for("accueil"))


# ==========================================
# LANCEMENT
# ==========================================

if __name__ == "__main__":
    print("===================================")
    print("       BDK SERVICES EST PRET")
    print("===================================")
    app.run(host="0.0.0.0", port=5000, debug=True)