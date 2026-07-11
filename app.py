from flask import Flask
from flask import render_template
from flask import request
from flask import redirect
from flask import flash
import sys
import subprocess
from crypto.enroll import enroll_user
from crypto.config import KEYS_DIR
from crypto.config import UPLOADS_DIR
from crypto.storage import PackageStorage
from crypto.config import ENCRYPTED_DIR
from crypto.decrypt import decrypt_package
app=Flask(__name__)

app.secret_key="biocrypt_secret"

import os

app.config["UPLOAD_FOLDER"] = str(UPLOADS_DIR)

from crypto.encrypt import (

    encrypt_message,

    encrypt_file

)




@app.route("/")
def home():

    return render_template(
        "index.html"
    )


@app.route("/dashboard")
def dashboard():

    return render_template(
        "dashboard.html"
    )

@app.route("/register")
def register():

    return render_template(
        "register.html"
    )


@app.route("/register_user", methods=["POST"])
def register_user():

    username = request.form["username"]

    success, message = enroll_user(username)

    flash(message)

    return redirect("/register")


@app.route("/send")
def send():

    return render_template(
        "send.html"
    )

@app.route("/encrypt", methods=["POST"])
def encrypt():

    sender = request.form["sender"]

    receiver = request.form["username"]

    send_type = request.form["type"]

    if send_type == "message":

        package = encrypt_message(

            sender,

            receiver,

            request.form["message"]

        )

    else:

        file = request.files["file"]

        filepath = UPLOADS_DIR / file.filename

        file.save(filepath)

        package = encrypt_file(

            sender,

            receiver,

            filepath

        )

    flash(

        f"Encrypted Successfully!\nPackage:\n{package}"

    )

    return redirect("/send")

@app.route("/receive")
def receive():

    return render_template(

        "receive.html",

        packages=[]

    )

@app.route("/load_inbox", methods=["POST"])
def load_inbox():

    username = request.form["username"]

    packages = PackageStorage.get_packages(

        username

    )

    return render_template(

        "receive.html",

        username=username,

        packages=packages

    )


@app.route("/decrypt", methods=["POST"])
def decrypt():

    username = request.form["username"]

    package = request.form["package"]

    package_path = ENCRYPTED_DIR / username / package

    result = decrypt_package(

        username,

        package_path

    )

    if result["success"]:

        if result["type"] == "message":

            return render_template(

                "receive.html",

                username=username,

                packages=PackageStorage.get_packages(username),

                decrypted=result["message"]

            )

        else:

            return render_template(

                "receive.html",

                username=username,

                packages=PackageStorage.get_packages(username),

                file=result["filename"]

            )

    return render_template(

        "receive.html",

        username=username,

        packages=PackageStorage.get_packages(username),

        error=result["error"]

    )


if __name__=="__main__":

    app.run(
        debug=True
    )