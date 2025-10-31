#!/usr/bin/env node

import WebSocket from 'ws';
import express from 'express';
import { createServer } from 'http';
import { Server as SocketIOServer } from 'socket.io';
import chalk from 'chalk';
import { Command } from 'commander';
import inquirer from 'inquirer';
import blessed from 'blessed';
import { JsonDB, Config } from 'node-json-db';
import { v4 as uuidv4 } from 'uuid';
import moment from 'moment';
import _ from 'lodash';
import fs from 'fs/promises';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

class WebSocketTrafficAnalyzer {
    constructor() {
        this.connections = new Map();
        this.messages = [];
        this.statistics = {
            totalConnections: 0,
            totalMessages: 0,
            bytesTransferred: 0,
            protocols: new Set(),
            origins: new Set(),
            messageTypes: new Map()
        };
        
        this.db = new JsonDB(new Config("websocket_analysis", true, false, '/'));
        this.isRecording = false;
        this.filters = {
            protocol: null,
            origin: null,
            messageType: null,
            contentFilter: null
        };
        
        this.setupSignalHandlers();
    }

    printBanner() {
        console.log(chalk.cyan(`
╔══════════════════════════════════════════════════════════════════════════════╗
║                        WebSocket Traffic Analyzer v1.0                      ║
║                     Advanced Network Monitoring Suite                       ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  🌐 Real-time WebSocket Monitoring     📊 Traffic Pattern Analysis          ║
║  🔍 Message Content Analysis           🎯 Protocol Fingerprinting           ║
║  🚀 API Endpoint Discovery             🔐 Security Vulnerability Detection  ║
║  📈 Performance Metrics                🛡️  Anomaly Detection                ║
╚══════════════════════════════════════════════════════════════════════════════╝
        `));
    }

    async startProxyServer(targetHost, targetPort, proxyPort = 8080) {
        console.log(chalk.yellow('🚀 Starting WebSocket proxy server...'));
        
        const app = express();
        const server = createServer(app);
        const io = new SocketIOServer(server, {
            cors: { origin: "*" }
        });

        // WebSocket proxy
        const wss = new WebSocket.Server({ 
            server,
            path: '/ws-proxy'
        });

        wss.on('connection', (ws, req) => {
            const connectionId = uuidv4();
            const clientInfo = {
                id: connectionId,
                ip: req.socket.remoteAddress,
                userAgent: req.headers['user-agent'],
                origin: req.headers.origin,
                protocol: req.headers['sec-websocket-protocol'],
                connectedAt: new Date(),
                messageCount: 0,
                bytesReceived: 0,
                bytesSent: 0
            };

            this.connections.set(connectionId, clientInfo);
            this.statistics.totalConnections++;
            
            if (clientInfo.protocol) {
                this.statistics.protocols.add(clientInfo.protocol);
            }
            if (clientInfo.origin) {
                this.statistics.origins.add(clientInfo.origin);
            }

            console.log(chalk.green(`📡 New WebSocket connection: ${connectionId}`));
            console.log(chalk.gray(`   IP: ${clientInfo.ip}`));
            console.log(chalk.gray(`   Origin: ${clientInfo.origin || 'Unknown'}`));
            console.log(chalk.gray(`   Protocol: ${clientInfo.protocol || 'None'}`));

            // Create connection to target server
            const targetWs = new WebSocket(`ws://${targetHost}:${targetPort}`);
            
            // Forward messages from client to target
            ws.on('message', (data) => {
                const message = {
                    id: uuidv4(),
                    connectionId,
                    direction: 'outbound',
                    timestamp: new Date(),
                    size: data.length,
                    type: this.detectMessageType(data),
                    content: this.parseMessageContent(data),
                    rawData: data.toString()
                };

                this.analyzeMessage(message);
                this.logMessage(message);
                
                clientInfo.messageCount++;
                clientInfo.bytesSent += data.length;
                this.statistics.totalMessages++;
                this.statistics.bytesTransferred += data.length;

                if (targetWs.readyState === WebSocket.OPEN) {
                    targetWs.send(data);
                }
            });

            // Forward messages from target to client
            targetWs.on('message', (data) => {
                const message = {
                    id: uuidv4(),
                    connectionId,
                    direction: 'inbound',
                    timestamp: new Date(),
                    size: data.length,
                    type: this.detectMessageType(data),
                    content: this.parseMessageContent(data),
                    rawData: data.toString()
                };

                this.analyzeMessage(message);
                this.logMessage(message);
                
                clientInfo.messageCount++;
                clientInfo.bytesReceived += data.length;
                this.statistics.totalMessages++;
                this.statistics.bytesTransferred += data.length;

                if (ws.readyState === WebSocket.OPEN) {
                    ws.send(data);
                }
            });

            ws.on('close', () => {
                console.log(chalk.red(`📡 WebSocket disconnected: ${connectionId}`));
                this.connections.delete(connectionId);
                targetWs.close();
            });

            targetWs.on('close', () => {
                ws.close();
            });

            ws.on('error', (error) => {
                console.error(chalk.red(`❌ WebSocket error: ${error.message}`));
            });
        });

        // REST API for analysis data
        app.get('/api/connections', (req, res) => {
            res.json(Array.from(this.connections.values()));
        });

        app.get('/api/messages', (req, res) => {
            const { limit = 100, filter } = req.query;
            let messages = this.messages.slice(-limit);
            
            if (filter) {
                messages = messages.filter(msg => 
                    msg.content.toLowerCase().includes(filter.toLowerCase())
                );
            }
            
            res.json(messages);
        });

        app.get('/api/statistics', (req, res) => {
            res.json({
                ...this.statistics,
                protocols: Array.from(this.statistics.protocols),
                origins: Array.from(this.statistics.origins),
                messageTypes: Object.fromEntries(this.statistics.messageTypes),
                activeConnections: this.connections.size
            });
        });

        app.get('/api/analysis/:connectionId', (req, res) => {
            const analysis = this.analyzeConnection(req.params.connectionId);
            res.json(analysis);
        });

        // Serve dashboard
        app.use(express.static(path.join(__dirname, 'dashboard')));
        
        server.listen(proxyPort, () => {
            console.log(chalk.green(`✅ WebSocket proxy server running on port ${proxyPort}`));
            console.log(chalk.cyan(`📊 Dashboard: http://localhost:${proxyPort}`));
            console.log(chalk.cyan(`🔌 WebSocket endpoint: ws://localhost:${proxyPort}/ws-proxy`));
        });

        return server;
    }

    detectMessageType(data) {
        try {
            const str = data.toString();
            
            // JSON detection
            if (str.startsWith('{') || str.startsWith('[')) {
                JSON.parse(str);
                return 'json';
            }
            
            // XML detection
            if (str.startsWith('<')) {
                return 'xml';
            }
            
            // Binary detection
            if (data instanceof Buffer && !this.isTextData(data)) {
                return 'binary';
            }
            
            // Protocol-specific detection
            if (str.includes('{"type":') || str.includes('"event":')) {
                return 'event';
            }
            
            if (str.includes('ping') || str.includes('pong')) {
                return 'heartbeat';
            }
            
            return 'text';
            
        } catch (e) {
            return 'unknown';
        }
    }

    parseMessageContent(data) {
        try {
            const str = data.toString();
            
            if (this.detectMessageType(data) === 'json') {
                const parsed = JSON.parse(str);
                return {
                    type: 'json',
                    parsed: parsed,
                    preview: this.generatePreview(parsed)
                };
            }
            
            return {
                type: 'text',
                content: str,
                preview: str.substring(0, 100) + (str.length > 100 ? '...' : '')
            };
            
        } catch (e) {
            return {
                type: 'raw',
                content: data.toString('hex'),
                preview: 'Binary data (' + data.length + ' bytes)'
            };
        }
    }

    analyzeMessage(message) {
        // Update message type statistics
        const type = message.type;
        this.statistics.messageTypes.set(type, 
            (this.statistics.messageTypes.get(type) || 0) + 1);

        // Store message for analysis
        this.messages.push(message);
        
        // Keep only last 10000 messages to prevent memory issues
        if (this.messages.length > 10000) {
            this.messages = this.messages.slice(-10000);
        }

        // Real-time analysis
        this.performRealTimeAnalysis(message);
    }

    performRealTimeAnalysis(message) {
        // Detect suspicious patterns
        const suspiciousPatterns = [
            /password/i,
            /token/i,
            /api[_-]?key/i,
            /secret/i,
            /auth/i,
            /session/i,
            /cookie/i,
            /credit[_-]?card/i,
            /ssn/i,
            /social[_-]?security/i
        ];

        const content = message.rawData.toLowerCase();
        const foundPatterns = suspiciousPatterns.filter(pattern => pattern.test(content));
        
        if (foundPatterns.length > 0) {
            console.log(chalk.red(`🚨 SECURITY ALERT: Sensitive data detected in message ${message.id}`));
            console.log(chalk.yellow(`   Patterns: ${foundPatterns.map(p => p.source).join(', ')}`));
            
            // Log to security events
            this.logSecurityEvent({
                type: 'sensitive_data',
                messageId: message.id,
                patterns: foundPatterns.map(p => p.source),
                timestamp: new Date()
            });
        }

        // Detect API calls
        if (message.type === 'json' && message.content.parsed) {
            const parsed = message.content.parsed;
            if (parsed.method || parsed.action || parsed.command) {
                console.log(chalk.blue(`🔍 API Call detected: ${parsed.method || parsed.action || parsed.command}`));
            }
        }

        // Detect unusual message sizes
        if (message.size > 1024 * 1024) { // 1MB
            console.log(chalk.yellow(`⚠️  Large message detected: ${message.size} bytes`));
        }
    }

    logMessage(message) {
        if (!this.isRecording) return;

        const logEntry = {
            ...message,
            timestamp: message.timestamp.toISOString()
        };

        // Save to database
        try {
            this.db.push(`/messages[]`, logEntry, true);
        } catch (error) {
            console.error(chalk.red(`❌ Failed to log message: ${error.message}`));
        }
    }

    logSecurityEvent(event) {
        try {
            this.db.push(`/security_events[]`, event, true);
        } catch (error) {
            console.error(chalk.red(`❌ Failed to log security event: ${error.message}`));
        }
    }

    analyzeConnection(connectionId) {
        const connection = this.connections.get(connectionId);
        if (!connection) return null;

        const connectionMessages = this.messages.filter(msg => msg.connectionId === connectionId);
        
        const analysis = {
            connection: connection,
            messageCount: connectionMessages.length,
            totalBytes: connectionMessages.reduce((sum, msg) => sum + msg.size, 0),
            messageTypes: _.countBy(connectionMessages, 'type'),
            timeRange: {
                start: connectionMessages[0]?.timestamp,
                end: connectionMessages[connectionMessages.length - 1]?.timestamp
            },
            patterns: this.detectPatterns(connectionMessages),
            anomalies: this.detectAnomalies(connectionMessages)
        };

        return analysis;
    }

    detectPatterns(messages) {
        const patterns = {
            heartbeat: messages.filter(msg => msg.type === 'heartbeat').length,
            apiCalls: messages.filter(msg => 
                msg.type === 'json' && 
                msg.content.parsed && 
                (msg.content.parsed.method || msg.content.parsed.action)
            ).length,
            largeMessages: messages.filter(msg => msg.size > 10000).length,
            frequentMessages: this.detectFrequentMessages(messages)
        };

        return patterns;
    }

    detectAnomalies(messages) {
        const anomalies = [];
        
        // Detect message size anomalies
        const sizes = messages.map(msg => msg.size);
        const avgSize = _.mean(sizes);
        const stdDev = this.calculateStdDev(sizes, avgSize);
        
        messages.forEach(msg => {
            if (Math.abs(msg.size - avgSize) > 2 * stdDev) {
                anomalies.push({
                    type: 'size_anomaly',
                    messageId: msg.id,
                    value: msg.size,
                    expected: avgSize,
                    severity: 'medium'
                });
            }
        });

        // Detect timing anomalies
        const intervals = [];
        for (let i = 1; i < messages.length; i++) {
            const interval = messages[i].timestamp - messages[i-1].timestamp;
            intervals.push(interval);
        }
        
        const avgInterval = _.mean(intervals);
        intervals.forEach((interval, index) => {
            if (interval < avgInterval * 0.1) { // Very fast messages
                anomalies.push({
                    type: 'timing_anomaly',
                    messageIndex: index + 1,
                    interval: interval,
                    severity: 'low'
                });
            }
        });

        return anomalies;
    }

    startInteractiveMode() {
        const screen = blessed.screen({
            smartCSR: true,
            title: 'WebSocket Traffic Analyzer'
        });

        // Create layout
        const connectionsList = blessed.list({
            parent: screen,
            label: ' Active Connections ',
            top: 0,
            left: 0,
            width: '30%',
            height: '50%',
            border: { type: 'line' },
            style: {
                border: { fg: 'cyan' },
                selected: { bg: 'blue' }
            },
            keys: true,
            vi: true
        });

        const messagesList = blessed.list({
            parent: screen,
            label: ' Recent Messages ',
            top: 0,
            left: '30%',
            width: '70%',
            height: '50%',
            border: { type: 'line' },
            style: {
                border: { fg: 'cyan' },
                selected: { bg: 'blue' }
            },
            keys: true,
            vi: true,
            scrollable: true
        });

        const statisticsBox = blessed.box({
            parent: screen,
            label: ' Statistics ',
            top: '50%',
            left: 0,
            width: '50%',
            height: '50%',
            border: { type: 'line' },
            style: { border: { fg: 'cyan' } },
            content: 'Loading statistics...'
        });

        const logBox = blessed.log({
            parent: screen,
            label: ' Activity Log ',
            top: '50%',
            left: '50%',
            width: '50%',
            height: '50%',
            border: { type: 'line' },
            style: { border: { fg: 'cyan' } },
            scrollable: true,
            alwaysScroll: true
        });

        // Update display every second
        const updateDisplay = () => {
            // Update connections list
            const connections = Array.from(this.connections.values());
            connectionsList.setItems(connections.map(conn => 
                `${conn.id.substring(0, 8)} - ${conn.ip} (${conn.messageCount} msgs)`
            ));

            // Update messages list
            const recentMessages = this.messages.slice(-20);
            messagesList.setItems(recentMessages.map(msg => 
                `${moment(msg.timestamp).format('HH:mm:ss')} [${msg.direction}] ${msg.type} - ${msg.content.preview}`
            ));

            // Update statistics
            const stats = `
Total Connections: ${this.statistics.totalConnections}
Active Connections: ${this.connections.size}
Total Messages: ${this.statistics.totalMessages}
Bytes Transferred: ${(this.statistics.bytesTransferred / 1024).toFixed(2)} KB
Protocols: ${Array.from(this.statistics.protocols).join(', ') || 'None'}
Origins: ${Array.from(this.statistics.origins).join(', ') || 'None'}
            `.trim();
            statisticsBox.setContent(stats);

            screen.render();
        };

        setInterval(updateDisplay, 1000);

        // Key bindings
        screen.key(['escape', 'q', 'C-c'], () => {
            return process.exit(0);
        });

        screen.key(['r'], () => {
            this.isRecording = !this.isRecording;
            logBox.log(`Recording ${this.isRecording ? 'started' : 'stopped'}`);
        });

        screen.key(['c'], () => {
            this.messages = [];
            this.statistics.totalMessages = 0;
            logBox.log('Messages cleared');
        });

        logBox.log('WebSocket Traffic Analyzer started');
        logBox.log('Press "r" to toggle recording, "c" to clear messages, "q" to quit');

        screen.render();
    }

    generatePreview(obj) {
        if (typeof obj === 'string') {
            return obj.substring(0, 50) + (obj.length > 50 ? '...' : '');
        }
        
        if (typeof obj === 'object') {
            const keys = Object.keys(obj);
            if (keys.length === 0) return '{}';
            
            const preview = keys.slice(0, 3).map(key => {
                const value = obj[key];
                const valueStr = typeof value === 'string' ? 
                    `"${value.substring(0, 20)}"` : 
                    JSON.stringify(value).substring(0, 20);
                return `${key}: ${valueStr}`;
            }).join(', ');
            
            return `{${preview}${keys.length > 3 ? '...' : ''}}`;
        }
        
        return String(obj).substring(0, 50);
    }

    isTextData(buffer) {
        for (let i = 0; i < Math.min(buffer.length, 1000); i++) {
            const byte = buffer[i];
            if (byte < 32 && byte !== 9 && byte !== 10 && byte !== 13) {
                return false;
            }
        }
        return true;
    }

    calculateStdDev(values, mean) {
        const squaredDiffs = values.map(value => Math.pow(value - mean, 2));
        const avgSquaredDiff = _.mean(squaredDiffs);
        return Math.sqrt(avgSquaredDiff);
    }

    detectFrequentMessages(messages) {
        const contentCounts = _.countBy(messages, msg => msg.content.preview);
        return Object.entries(contentCounts)
            .filter(([content, count]) => count > 5)
            .map(([content, count]) => ({ content, count }));
    }

    setupSignalHandlers() {
        process.on('SIGINT', () => {
            console.log(chalk.yellow('\n🛑 Shutting down gracefully...'));
            this.saveAnalysisReport();
            process.exit(0);
        });
    }

    async saveAnalysisReport() {
        const report = {
            timestamp: new Date().toISOString(),
            statistics: {
                ...this.statistics,
                protocols: Array.from(this.statistics.protocols),
                origins: Array.from(this.statistics.origins),
                messageTypes: Object.fromEntries(this.statistics.messageTypes)
            },
            connections: Array.from(this.connections.values()),
            recentMessages: this.messages.slice(-100),
            summary: {
                totalConnections: this.statistics.totalConnections,
                totalMessages: this.statistics.totalMessages,
                bytesTransferred: this.statistics.bytesTransferred,
                analysisDate: new Date().toISOString()
            }
        };

        const filename = `websocket-analysis-${moment().format('YYYY-MM-DD-HH-mm-ss')}.json`;
        
        try {
            await fs.writeFile(filename, JSON.stringify(report, null, 2));
            console.log(chalk.green(`📊 Analysis report saved: ${filename}`));
        } catch (error) {
            console.error(chalk.red(`❌ Failed to save report: ${error.message}`));
        }
    }
}

// CLI Interface
const program = new Command();

program
    .name('websocket-traffic-analyzer')
    .description('Advanced WebSocket traffic analysis and monitoring tool')
    .version('1.0.0');

program
    .command('proxy')
    .description('Start WebSocket proxy server')
    .option('-t, --target <host>', 'Target WebSocket server host', 'localhost')
    .option('-p, --port <port>', 'Target WebSocket server port', '3000')
    .option('-l, --listen <port>', 'Proxy server listen port', '8080')
    .action(async (options) => {
        const analyzer = new WebSocketTrafficAnalyzer();
        analyzer.printBanner();
        await analyzer.startProxyServer(options.target, options.port, options.listen);
    });

program
    .command('monitor')
    .description('Start interactive monitoring mode')
    .action(() => {
        const analyzer = new WebSocketTrafficAnalyzer();
        analyzer.printBanner();
        analyzer.startInteractiveMode();
    });

program
    .command('analyze')
    .description('Analyze WebSocket traffic from log file')
    .argument('<logfile>', 'Log file to analyze')
    .action(async (logfile) => {
        console.log(chalk.blue(`📊 Analyzing log file: ${logfile}`));
        // Implementation for log file analysis
    });

if (process.argv.length === 2) {
    program.help();
} else {
    program.parse();
}
