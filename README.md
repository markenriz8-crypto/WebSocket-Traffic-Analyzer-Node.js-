# WebSocket Traffic Analyzer

Advanced WebSocket traffic analysis and monitoring tool for real-time network analysis, API interception, and security research.

## Features

- 🌐 **Real-time WebSocket Monitoring**: Live traffic analysis and interception
- 🔍 **Message Content Analysis**: JSON, XML, binary data parsing and analysis
- 🎯 **Protocol Fingerprinting**: Automatic protocol detection and classification
- 📊 **Traffic Pattern Analysis**: Statistical analysis and anomaly detection
- 🚀 **API Endpoint Discovery**: Automatic API call detection and mapping
- 🔐 **Security Vulnerability Detection**: Sensitive data exposure detection
- 📈 **Performance Metrics**: Connection statistics and throughput analysis
- 🛡️ **Anomaly Detection**: Unusual traffic pattern identification

## Installation

```bash
npm install
```

## Usage

### WebSocket Proxy Mode
```bash
# Start proxy server (intercepts traffic between client and server)
node index.js proxy --target localhost --port 3000 --listen 8080

# With custom target
node index.js proxy -t api.example.com -p 443 -l 8080
```

### Interactive Monitoring
```bash
# Start interactive terminal interface
node index.js monitor
```

### Log Analysis
```bash
# Analyze existing log files
node index.js analyze websocket-traffic.log
```

## Proxy Server Features

### Real-time Traffic Interception
The proxy server sits between WebSocket clients and servers, capturing all traffic:

```javascript
// Client connects to proxy
const ws = new WebSocket('ws://localhost:8080/ws-proxy');

// Proxy forwards to actual server
// All messages are intercepted and analyzed
```

### Dashboard Interface
Access the web dashboard at `http://localhost:8080` for:
- Live connection monitoring
- Message history browsing
- Statistical analysis
- Export capabilities

### REST API Endpoints
```bash
# Get active connections
GET /api/connections

# Get recent messages
GET /api/messages?limit=100&filter=keyword

# Get traffic statistics
GET /api/statistics

# Get connection analysis
GET /api/analysis/:connectionId
```

## Message Analysis

### Automatic Type Detection
```javascript
// JSON messages
{"type": "chat", "message": "Hello World"}

// Event-based protocols
{"event": "user_join", "data": {...}}

// Binary data
<Buffer 89 50 4e 47 0d 0a 1a 0a>

// Heartbeat/Keep-alive
ping/pong
```

### Content Parsing
- **JSON**: Full object parsing and structure analysis
- **XML**: Tag and attribute extraction
- **Binary**: Hex dump and pattern analysis
- **Text**: Encoding detection and content preview

### Security Analysis
Automatic detection of sensitive data:
- Passwords and tokens
- API keys and secrets
- Authentication data
- Credit card numbers
- Personal information

## Interactive Mode

### Terminal Interface
```
┌─ Active Connections ─────────────┐┌─ Recent Messages ──────────────────────┐
│ abc12345 - 192.168.1.100 (15 msgs)││ 14:30:15 [out] json - {"type":"chat"} │
│ def67890 - 192.168.1.101 (8 msgs) ││ 14:30:16 [in] event - user_joined     │
│ ghi11121 - 192.168.1.102 (23 msgs)││ 14:30:17 [out] heartbeat - ping       │
└───────────────────────────────────┘└─────────────────────────────────────────┘
┌─ Statistics ─────────────────────┐┌─ Activity Log ──────────────────────────┐
│ Total Connections: 15            ││ WebSocket Traffic Analyzer started      │
│ Active Connections: 3            ││ Recording started                        │
│ Total Messages: 1,247            ││ 🚨 SECURITY ALERT: Sensitive data      │
│ Bytes Transferred: 45.2 KB       ││ 🔍 API Call detected: getUserProfile   │
│ Protocols: socket.io, custom     ││ ⚠️  Large message detected: 1.2MB      │
└───────────────────────────────────┘└─────────────────────────────────────────┘
```

### Keyboard Controls
- `r` - Toggle recording
- `c` - Clear message history
- `q` - Quit application
- `↑/↓` - Navigate lists

## Advanced Analysis

### Pattern Detection
```javascript
// Detect API call patterns
const apiCalls = messages.filter(msg => 
    msg.type === 'json' && 
    (msg.content.method || msg.content.action)
);

// Identify heartbeat patterns
const heartbeats = messages.filter(msg => 
    msg.type === 'heartbeat' || 
    msg.content.includes('ping')
);
```

### Anomaly Detection
- **Size Anomalies**: Messages significantly larger/smaller than average
- **Timing Anomalies**: Unusual message frequency patterns
- **Content Anomalies**: Unexpected data types or structures
- **Protocol Anomalies**: Deviations from expected protocol behavior

### Statistical Analysis
```javascript
{
    "totalConnections": 45,
    "totalMessages": 12847,
    "bytesTransferred": 2847392,
    "averageMessageSize": 221.5,
    "messageTypes": {
        "json": 8234,
        "text": 3421,
        "binary": 892,
        "heartbeat": 300
    },
    "protocolDistribution": {
        "socket.io": 0.65,
        "custom": 0.25,
        "raw": 0.10
    }
}
```

## Security Research Applications

### API Security Testing
```bash
# Monitor API WebSocket endpoints
node index.js proxy -t api.target.com -p 443 -l 8080

# Analyze authentication flows
# Detect authorization bypasses
# Identify data exposure
```

### Protocol Analysis
```javascript
// Custom protocol reverse engineering
const protocolAnalysis = {
    messageStructure: analyzeMessageStructure(messages),
    commandMapping: extractCommands(messages),
    stateTransitions: mapStateTransitions(messages)
};
```

### Vulnerability Detection
- **Authentication Bypass**: Unprotected message types
- **Data Exposure**: Sensitive information in messages
- **Injection Attacks**: Malformed message handling
- **DoS Vectors**: Resource exhaustion patterns

## Real-world Examples

### Chat Application Analysis
```javascript
// Monitor chat application WebSocket traffic
const chatAnalysis = {
    userMessages: filterMessagesByType('chat'),
    systemEvents: filterMessagesByType('system'),
    mediaSharing: detectMediaMessages(),
    privateMessages: detectPrivateChannels()
};
```

### Trading Platform Monitoring
```javascript
// Analyze financial WebSocket feeds
const tradingAnalysis = {
    priceUpdates: filterPriceData(),
    orderEvents: extractOrderFlow(),
    marketData: analyzeMarketFeeds(),
    userActions: trackUserActivity()
};
```

### Gaming Protocol Analysis
```javascript
// Reverse engineer game protocols
const gameAnalysis = {
    playerActions: extractPlayerCommands(),
    gameState: trackStateUpdates(),
    cheatDetection: analyzeAnomalousActions(),
    networkOptimization: measureLatency()
};
```

## Export and Reporting

### Analysis Reports
```javascript
{
    "timestamp": "2024-01-15T10:30:00Z",
    "summary": {
        "duration": "2h 15m",
        "totalConnections": 23,
        "totalMessages": 5847,
        "suspiciousActivity": 3,
        "apiEndpoints": 12
    },
    "securityFindings": [
        {
            "type": "sensitive_data_exposure",
            "severity": "high",
            "description": "Password transmitted in plaintext",
            "messageId": "abc123",
            "timestamp": "2024-01-15T10:45:23Z"
        }
    ],
    "protocolAnalysis": {
        "identifiedProtocols": ["socket.io", "custom"],
        "messageTypes": {...},
        "apiEndpoints": [...]
    }
}
```

### Data Export Formats
- **JSON**: Machine-readable analysis data
- **CSV**: Tabular data for spreadsheet analysis
- **PCAP**: Network capture format for Wireshark
- **HTML**: Interactive web report

## Performance Considerations

### Memory Management
- Automatic message buffer rotation (10,000 message limit)
- Connection cleanup on disconnect
- Periodic garbage collection

### Scalability
- Handles hundreds of concurrent connections
- Efficient message parsing and storage
- Real-time analysis without blocking

### Resource Usage
```
Connections | Memory Usage | CPU Usage
------------|--------------|----------
1-10        | 50MB         | 5%
11-50       | 150MB        | 15%
51-100      | 300MB        | 25%
100+        | 500MB+       | 35%+
```

## Educational Use Cases

### Network Protocol Education
- Demonstrate WebSocket protocol mechanics
- Show real-time bidirectional communication
- Analyze protocol overhead and efficiency

### Security Awareness Training
- Identify common WebSocket vulnerabilities
- Demonstrate traffic analysis techniques
- Practice incident response scenarios

### Development and Debugging
- Debug WebSocket application issues
- Monitor API performance and reliability
- Validate message formats and protocols

## Legal and Ethical Considerations

This tool is designed for:
- **Educational purposes** - Learning network protocols and security
- **Authorized testing** - Security assessment with proper permission
- **Development and debugging** - Application development support
- **Research** - Academic and professional security research

**Important**: Only use on networks and applications you own or have explicit permission to monitor. Unauthorized traffic interception may violate laws and regulations.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Implement new analysis features
4. Add comprehensive tests
5. Submit a pull request

## License

MIT License - Educational and research use only.
