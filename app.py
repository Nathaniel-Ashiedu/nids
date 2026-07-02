from flask import Flask, render_template, jsonify
from database import init_db, get_alerts, get_alert_counts
import threading
from detector import start_sniffing

app = Flask(__name__)

@app.route('/')
def index():
    """Serve the main dashboard page."""
    return render_template('index.html')

@app.route('/api/alerts')
def api_alerts():
    """Return recent alerts as JSON for the dashboard table."""
    alerts = get_alerts(limit=100)
    return jsonify([
        {
            'id': row[0],
            'timestamp': row[1],
            'alert_type': row[2],
            'src_ip': row[3],
            'dst_ip': row[4],
            'details': row[5],
        }
        for row in alerts
    ])

@app.route('/api/counts')
def api_counts():
    """Return alert type counts as JSON for the chart."""
    counts = get_alert_counts()
    return jsonify([
        {'alert_type': row[0], 'count': row[1]}
        for row in counts
    ])

if __name__ == '__main__':
    # Initialize the database
    init_db()

    # Start packet sniffing in a background thread
    sniffer_thread = threading.Thread(target=start_sniffing, daemon=True)
    sniffer_thread.start()

    # Start the Flask web server
    print("[*] Dashboard running at http://127.0.0.1:5000")
    app.run(debug=False, host='127.0.0.1', port=5000)