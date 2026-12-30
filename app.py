import json

from flask import Flask, jsonify, render_template, request
from flask_sqlalchemy import SQLAlchemy

from scanner.nmap_scan import run_nmap
from scanner.shodan_lookup import get_shodan_info
from scanner.targets import clean_target

db = SQLAlchemy()


class ScanResult(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target = db.Column(db.String(253))
    nmap_result = db.Column(db.Text)
    shodan_result = db.Column(db.Text)


def create_app(database_uri="sqlite:///cyberpulse.db"):
    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = database_uri
    db.init_app(app)
    with app.app_context():
        db.create_all()

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.post("/scan")
    def scan():
        # Other websites can't set this header, so they can't start scans.
        if request.headers.get("X-Requested-With") != "CyberPulse":
            return jsonify(error="Start scans from the CyberPulse page."), 403
        try:
            target = clean_target(request.form.get("target"))
        except ValueError as error:
            return jsonify(error=str(error)), 400
        try:
            nmap_data = run_nmap(target)
        except Exception:
            app.logger.exception("Scan failed")
            return jsonify(error="The scan failed. Check that Nmap is installed."), 500

        shodan_data = get_shodan_info(target)
        db.session.add(ScanResult(
            target=target,
            nmap_result=json.dumps(nmap_data),
            shodan_result=json.dumps(shodan_data),
        ))
        db.session.commit()
        return jsonify(nmap=nmap_data, shodan=shodan_data)

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000)
