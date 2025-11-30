// Connect to Socket.IO server
const socket = io('http://localhost:5000', {
    reconnection: true,
    reconnectionDelay: 1000,
    reconnectionDelayMax: 5000,
    reconnectionAttempts: 5
});

// Cache DOM elements
const elements = {
    backendStatus: document.getElementById('backendStatus'),
    packetsAnalyzed: document.getElementById('packetsAnalyzed'),
    packetsChange: document.getElementById('packetsChange'),
    activeConnections: document.getElementById('activeConnections'),
    connectionsChange: document.getElementById('connectionsChange'),
    threatsBlocked: document.getElementById('threatsBlocked'),
    systemStatus: document.getElementById('systemStatus'),
    backendState: document.getElementById('backendState'),
    backendSubtext: document.getElementById('backendSubtext'),
    activityList: document.getElementById('activityList'),
    mlStatus: document.getElementById('mlStatus'),
    featuresStatus: document.getElementById('featuresStatus'),
    monitoringStatus: document.getElementById('monitoringStatus'),
    networkStatus: document.getElementById('networkStatus'),
    viewLogs: document.getElementById('viewLogs')
};

// State management
let state = {
    threatsBlockedCount: 0,
    activeConnectionsCount: 0,
    packetsAnalyzedCount: 0,
    isConnected: false,
    lastEventTime: null
};

// Socket.IO event handlers
socket.on('connect', () => {
    state.isConnected = true;
    updateBackendStatus(true);
    addActivityItem('System connected to backend successfully', 'info');
    console.log('Connected to backend');
});

socket.on('disconnect', () => {
    state.isConnected = false;
    updateBackendStatus(false);
    addActivityItem('Backend connection lost', 'error');
});

// Handle history of events when connecting
socket.on('history', (historyData) => {
    console.log('Received event history:', historyData);
    if (Array.isArray(historyData)) {
        historyData.forEach(event => {
            if (event.prediction === 1) {
                state.threatsBlockedCount++;
                const timestamp = new Date(event.timestamp).toLocaleTimeString();
                const details = event.event_type ? 
                    `${event.event_type} detected` : 
                    `Threat detected (confidence: ${(event.confidence * 100).toFixed(0)}%)`;
                addActivityItem(details, 'warning');
            }
        });
        updateStats();
    }
});

// Handle new network events (packets, threats)
socket.on('netdefend_event', (data) => {
    console.log('Received netdefend event:', data);
    state.lastEventTime = new Date();
    state.packetsAnalyzedCount++;
    
    if (data.event_type) {
        // Heuristic event (syn_flood, port_scan, etc)
        addActivityItem(`${data.event_type} detected from ${data.source || 'unknown'}`, 'warning');
    }
    
    if (data.prediction === 1) {
        // Malicious prediction
        state.threatsBlockedCount++;
        const confidence = data.confidence ? (data.confidence * 100).toFixed(0) : 'unknown';
        addActivityItem(`Malicious traffic blocked (confidence: ${confidence}%)`, 'error');
    }
    
    updateStats();
});

// Handle active connections count
socket.on('active_connections', (data) => {
    state.activeConnectionsCount = data.count || 0;
    updateStats();
});

// Handle login attempts
socket.on('login_attempts', (data) => {
    if (data.attempts && Array.isArray(data.attempts)) {
        const recent = data.attempts[0]; // most recent
        if (recent) {
            const status = recent.result === 'success' ? 'info' : 'warning';
            const msg = `Login attempt from ${recent.src} (${recent.user || 'unknown'}) - ${recent.result}`;
            addActivityItem(msg, status);
        }
    }
});

// Handle suspicious logins
socket.on('suspicious_login', (data) => {
    const msg = `Suspicious login blocked: ${data.user || 'unknown'} from ${data.src} - ${data.reason || 'unknown reason'}`;
    addActivityItem(msg, 'error');
});

// Handle system status updates
socket.on('system_status', (data) => {
    updateSystemStatus(data);
});
// Listen for NetDefend backend events (from Python server)
socket.on('netdefend_event', (data) => {
    console.log('Received netdefend_event:', data);

    // Show in Recent Activity
    addActivityItem(
        `Event received: ${data.type || data.event_type || 'unknown'} - ${data.details?.message || 'No details'}`,
        data.prediction === 1 ? 'error' : 'info'
    );

    // Increment Packets Analyzed
    let packets = parseInt(elements.packetsAnalyzed.textContent || '0') + 1;
    elements.packetsAnalyzed.textContent = packets.toLocaleString();

    // Increment Threats Blocked for suspicious events
    const isThreat = (data.prediction === 1) ||
                     (data.event_type === 'port_scan') ||
                     (data.event_type === 'syn_flood') ||
                     (data.event_type === 'failed_login_bruteforce');
    if (isThreat) {
        let threats = parseInt(elements.threatsBlocked.textContent || '0') + 1;
        elements.threatsBlocked.textContent = threats.toLocaleString();
        elements.systemStatus.textContent = "Threat detected and handled";
    }
});

// UI Update Functions
function updateBackendStatus(isOnline) {
    elements.backendStatus.textContent = isOnline ? 'Backend Online' : 'Backend Offline';
    elements.backendStatus.className = `backend-status ${isOnline ? 'online' : 'offline'}`;
    elements.backendState.textContent = isOnline ? 'Online' : 'Offline';
    elements.backendSubtext.textContent = isOnline ? 'Connected' : 'Connection lost';
}

function updateStats() {
    elements.packetsAnalyzed.textContent = state.packetsAnalyzedCount.toLocaleString();
    elements.activeConnections.textContent = state.activeConnectionsCount.toLocaleString();
    elements.threatsBlocked.textContent = state.threatsBlockedCount.toLocaleString();
    
    elements.packetsChange.textContent = state.lastEventTime ? 
        `Last activity: ${state.lastEventTime.toLocaleTimeString()}` : '';
    
    elements.connectionsChange.textContent = state.activeConnectionsCount > 0 ? 
        `${state.activeConnectionsCount} IPs monitored` : 'No active connections';
    
    elements.systemStatus.textContent = state.threatsBlockedCount > 0 ? 
        `${state.threatsBlockedCount} threat(s) blocked` : 'All systems secure';
}

function updateSystemStatus(data) {
    if (data.ml_model) {
        updateStatusElement(elements.mlStatus, data.ml_model);
    }
    if (data.features) {
        updateStatusElement(elements.featuresStatus, data.features);
    }
    if (data.monitoring) {
        updateStatusElement(elements.monitoringStatus, data.monitoring);
    }
    if (data.network) {
        updateStatusElement(elements.networkStatus, data.network);
    }
}

function updateStatusElement(element, status) {
    element.textContent = status;
    element.className = 'status-value ' + getStatusClass(status);
}

function getStatusClass(status) {
    const statusMap = {
        'active': 'active',
        'running': 'active',
        'loaded': 'active',
        'listening': 'active',
        'connected': 'active',
        'inactive': 'inactive',
        'stopped': 'inactive',
        'disconnected': 'inactive',
        'missing': 'inactive',
        'loading': 'loading'
    };
    return statusMap[status.toLowerCase()] || 'inactive';
}

function addActivityItem(message, type = 'info') {
    const item = document.createElement('div');
    item.className = `activity-item ${type}`;
    
    const timestamp = new Date().toLocaleTimeString();
    item.textContent = `[${timestamp}] ${message}`;
    
    elements.activityList.insertBefore(item, elements.activityList.firstChild);
    
    // Keep only last 10 items
    while (elements.activityList.children.length > 10) {
        elements.activityList.removeChild(elements.activityList.lastChild);
    }
}

// Event Listeners
elements.viewLogs.addEventListener('click', () => {
    // Request detailed logs or show all activity
    const allActivities = Array.from(elements.activityList.children)
        .map(item => item.textContent)
        .join('\n');
    
    if (allActivities) {
        // You could also send to backend if there's a dedicated logs endpoint
        console.log('Activity logs:\n', allActivities);
        addActivityItem('Logs requested - check browser console', 'info');
    }
});

// Initialize
function init() {
    updateStats();
    addActivityItem('Dashboard initialized', 'info');
}

// Start the application
init();