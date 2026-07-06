from flask import Flask, render_template, request
import os
from collections import Counter

from parser import parse_log
from database import create_database, insert_alert, get_alerts

import csv
from flask import Response

from collections import Counter, defaultdict

app = Flask(__name__)

UPLOAD_FOLDER = "uploads"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

create_database()


@app.route("/")
def home():

    alerts = get_alerts()

    protocol = request.args.get("protocol")
    severity = request.args.get("severity")

    if protocol:
        alerts = [a for a in alerts if a["protocol"] == protocol]

    if severity:
        alerts = [a for a in alerts if a["severity"] == severity]

    protocol_count = Counter(a["protocol"] for a in alerts)
    severity_count = Counter(a["severity"] for a in alerts)

    time_count = defaultdict(int)

    for alert in alerts:
        if alert["timestamp"]:
            hour = alert["timestamp"].split(":")[0]
            time_count[hour] += 1

    return render_template(
        "index.html",
        alerts=alerts,
        protocol_count=protocol_count,
        severity_count=severity_count,
        time_count=time_count
    )


@app.route("/upload", methods=["POST"])
def upload():

    file = request.files["file"]

    filepath = os.path.join(
        app.config["UPLOAD_FOLDER"],
        file.filename
    )

    file.save(filepath)

    alerts = parse_log(filepath)

    for alert in alerts:
        insert_alert(alert)

    return home()


if __name__ == "__main__":
    app.run(debug=True)

@app.route("/export")
def export():

    alerts = get_alerts()

    def generate():
        data = csv.writer(open("temp.csv","w",newline=""))

    import io

    output = io.StringIO()

    writer = csv.writer(output)

    writer.writerow([
        "Timestamp",
        "Severity",
        "Source IP",
        "Destination IP",
        "Protocol",
        "SID",
        "Message"
    ])

    for a in alerts:

        writer.writerow([
            a["timestamp"],
            a["severity"],
            a["src_ip"],
            a["dst_ip"],
            a["protocol"],
            a["sid"],
            a["message"]
        ])

    return Response(

        output.getvalue(),

        mimetype="text/csv",

        headers={

        "Content-Disposition":
        "attachment; filename=alerts.csv"

        }

    )