# NetDefend - ML-Powered Network Security

A cutting-edge network security system powered by machine learning, real-time threat detection, and automated healing mechanisms.

## 🛡️ Features

- **ML-Powered Threat Detection**: Random Forest model trained on network traffic patterns
- **Real-Time Monitoring**: Live packet analysis and connection tracking
- **Automated Response**: Self-healing mechanisms for detected threats
- **Explainable AI (XAI)**: SHAP-based threat explanations for transparency
- **Blockchain Logging**: Immutable event logging with blockchain integration
- **IoT Integration**: Raspberry Pi client support for distributed monitoring
- **Interactive Dashboard**: Real-time web interface with Socket.IO updates
- **Login Attempt Tracking**: Suspicious login detection and prevention

## 📋 System Architecture

```
NetDefend/
├── netdefend.py                 # Main backend server (Flask + Socket.IO)
├── netdefend-frontend/          # Web dashboard
│   ├── index.html              # Dashboard UI
│   ├── styles.css              # Modern styling
│   └── app.js                  # Real-time Socket.IO client
├── netdefend_software/         # Core modules
│   ├── blockchain.py           # Blockchain event logging
│   ├── self_heal.py            # Automated threat response
│   ├── xai_module.py           # Explainable AI (SHAP)
│   ├── netdefend_train.py      # Model training
│   └── raspberry_pi_client.py  # IoT client
└── requirements.txt            # Python dependencies
```

## 🚀 Quick Start

### Prerequisites
- Python 3.8+
- pip or conda
- Modern web browser

### Installation

1. **Clone the repository**
```bash
git clone https://github.com/MandarDahibhajan/netdefend.git
cd netdefend
```

2. **Create virtual environment**
```bash
python -m venv .venv
.venv\Scripts\activate  # Windows
# or
source .venv/bin/activate  # Linux/Mac
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

### Running the System

**Start the backend server:**
```bash
python netdefend.py
```

The server will start on `http://localhost:5000`

**Open the dashboard:**
Navigate to `http://localhost:5000` in your web browser

## 📊 API Endpoints

### REST API

- `POST /api/data` - Submit network event for analysis
- `POST /ingest` - Alternate data ingestion endpoint
- `GET /status` - Get current system status
- `POST /auto_heal` - Trigger manual healing action

### Socket.IO Events

**Client listens for:**
- `netdefend_event` - New threat detection
- `system_status` - System status update
- `active_connections` - Active connection count
- `login_attempts` - Login attempt update
- `suspicious_login` - Suspicious login detected
- `history` - Event history on connect

## 🔧 Configuration

Edit `netdefend.py` to modify:
```python
HOST, PORT = "0.0.0.0", 5000          # Server address
MODEL_PATH = "rf_netdefend_model.pkl"  # ML model file
FEATURES_FILE = "features.txt"         # Feature list
```

## 📈 Model Details

- **Algorithm**: Random Forest Classifier
- **Features**: 78 network traffic features
- **Training**: Binary classification (Normal/Intrusion)
- **Performance**: Real-time prediction capability

## 🔒 Security Features

- **Threat Classification**: Malicious vs. benign traffic
- **Suspicious Login Detection**: Rule-based + ML-driven detection
- **Multi-factor Analysis**: 
  - Failed login attempts tracking
  - Privileged account monitoring
  - Source IP analysis

## 🛠️ Development

### Training the Model

```bash
python netdefend_software/netdefend_train.py
```

### Running Tests

```bash
python -m pytest
```

## 📦 Dependencies

- **Flask**: Web framework
- **Flask-SocketIO**: Real-time communication
- **scikit-learn**: Machine learning
- **pandas**: Data processing
- **numpy**: Numerical computing
- **joblib**: Model serialization
- **SHAP**: Explainable AI
- **XGBoost**: Advanced ML models (optional)

## 🌐 Deployment

### Production Deployment

Use a production WSGI server:

```bash
pip install gunicorn python-socketio
gunicorn --worker-class eventlet -w 1 netdefend:app
```

### Docker

Create a `Dockerfile` for containerized deployment:

```dockerfile
FROM python:3.9
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
CMD ["python", "netdefend.py"]
```

## 📝 License

MIT License - See LICENSE file for details

## 🤝 Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Submit a pull request

## 👨‍💻 Author

**Mandar Dahibhajan**
- GitHub: [@MandarDahibhajan](https://github.com/MandarDahibhajan)

## 📞 Support

For issues and questions, please open an issue on GitHub.

---

**Last Updated**: November 2025

Built with ❤️ for network security
