from flask import Flask, jsonify
from flask_cors import CORS
from tls_simulation import run_tls_handshake, run_mitm_attack

app = Flask(__name__, static_folder='.', static_url_path='')
CORS(app)

#ruta koja vraca index.html
@app.route('/')
def index():
    return app.send_static_file('index.html')

#ruta koja poziva run_tls_handshake i vraca rezultat kao JSON
@app.route('/api/tls-handshake')
def tls_handshake():
    result = run_tls_handshake()
    return jsonify(result)

#ruta koja poziva run_mitm_attack i vraca rezultat kao JSON
@app.route('/api/mitm-attack')
def mitm_attack():
    result = run_mitm_attack()
    return jsonify(result)

if __name__ == '__main__':
   app.run(debug=True)