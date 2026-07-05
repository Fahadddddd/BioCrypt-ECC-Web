from flask import Flask
from flask import render_template
from flask import request
from flask import redirect
from flask import flash
import sys
import subprocess

app=Flask(__name__)

app.secret_key="biocrypt_secret"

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


@app.route(
    "/register_user",
    methods=["POST"]
)
def register_user():

    username=request.form["username"]

    result=subprocess.run(

        [
            sys.executable,
            "crypto/enroll.py",
            username
        ],

        # input=username+"\n",

        text=True,

        capture_output=True
    )

    print(result.stdout)
    print(result.stderr)

    flash(
        result.stdout
    )

    return redirect(
        "/register"
    )


@app.route("/send")
def send():

    return render_template(
        "send.html"
    )


@app.route("/receive")
def receive():

    return render_template(
        "receive.html"
    )

if __name__=="__main__":

    app.run(
        debug=True
    )