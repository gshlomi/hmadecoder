/**
 * Client-side Email Header Analyzer
 * Parses RFC 5322 email headers locally in the browser
 */

const ClientAnalyzer = {
    /**
     * Parse raw email headers into structured data
     */
    parse(headersText) {
        const lines = headersText.split(/\r?\n/);
        const headers = {};
        const receivedHeaders = []; // Special handling for Received headers
        let currentKey = null;
        let currentValue = [];

        // RFC 5322 header parsing (handles folded headers)
        for (const line of lines) {
            // Check if line starts with whitespace (continuation)
            if (/^[ \t]/.test(line) && currentKey) {
                currentValue.push(line.trim());
            } else {
                // Save previous header
                if (currentKey) {
                    const value = currentValue.join(' ').trim();
                    // Special handling for Received headers (collect all)
                    if (currentKey === 'received') {
                        receivedHeaders.push(value);
                    } else {
                        headers[currentKey] = value;
                    }
                }
                
                // Parse new header
                const match = line.match(/^([^ \t:]+):\s*(.*)$/);
                if (match) {
                    currentKey = match[1].toLowerCase();
                    currentValue = [match[2]];
                } else if (line.trim()) {
                    currentKey = null;
                    currentValue = [];
                }
            }
        }
        
        // Save last header
        if (currentKey) {
            const value = currentValue.join(' ').trim();
            if (currentKey === 'received') {
                receivedHeaders.push(value);
            } else {
                headers[currentKey] = value;
            }
        }

        // Store collected Received headers
        if (receivedHeaders.length > 0) {
            headers._received = receivedHeaders;
        }

        return headers;
    },

    /**
     * Extract authentication results (SPF, DKIM, DMARC)
     */
    extractAuthentication(headers) {
        const results = {
            spf: null,
            dkim: null,
            dmarc: null,
            auth_results: []
        };

        // Parse Authentication-Results header
        const authHeader = headers['authentication-results'] || headers['authenticationresults'] || '';
        
        if (authHeader) {
            // Common format: mx.google.com; spf=pass; dkim=pass; dmarc=pass
            const parts = authHeader.split(';').map(p => p.trim());
            
            for (const part of parts) {
                const [key, value] = part.split('=').map(s => s.trim());
                const lowerKey = key.toLowerCase();
                const lowerValue = (value || '').toLowerCase();
                
                if (lowerKey === 'spf') {
                    results.spf = this.parseAuthResult(lowerValue);
                    results.auth_results.push({ type: 'SPF', ...results.spf });
                } else if (lowerKey === 'dkim') {
                    results.dkim = this.parseAuthResult(lowerValue);
                    results.auth_results.push({ type: 'DKIM', ...results.dkim });
                } else if (lowerKey === 'dmarc') {
                    results.dmarc = this.parseAuthResult(lowerValue);
                    results.auth_results.push({ type: 'DMARC', ...results.dmarc });
                }
            }
        }

        // Also check Received-SPF header (legacy)
        if (!results.spf && headers['received-spf']) {
            const spfHeader = headers['received-spf'];
            const pass = spfHeader.toLowerCase().includes('pass');
            results.spf = { status: pass ? 'pass' : 'fail', detail: spfHeader };
            results.auth_results.push({ type: 'SPF', ...results.spf });
        }

        return results;
    },

    /**
     * Parse individual auth result
     */
    parseAuthResult(value) {
        const status = value.includes('pass') ? 'pass' : 
                       value.includes('fail') ? 'fail' : 
                       value.includes('softfail') ? 'softfail' : 
                       value.includes('neutral') ? 'neutral' : 
                       value.includes('none') ? 'none' : 'unknown';
        
        return {
            status,
            detail: value
        };
    },

    /**
     * Extract mail flow (hop-by-hop) from Received headers
     */
    extractMailFlow(headers) {
        const rawReceived = headers._received || [];
        const receivedHeaders = [];

        // Parse each Received header
        for (let i = 0; i < rawReceived.length; i++) {
            const received = rawReceived[i];
            const parsed = this.parseReceivedHeader(received, i);
            receivedHeaders.push(parsed);
        }

        // Calculate delays between hops
        const hops = this.calculateDelays(receivedHeaders);

        return hops;
    },

    /**
     * Parse a single Received header
     */
    parseReceivedHeader(header, index) {
        const hop = {
            index: index + 1,
            from: null,
            by: null,
            via: null,
            with: null,
            id: null,
            timestamp: null,
            delay: null
        };

        // Pattern: from <host> ( [<ip>]) by <host> [via <protocol>] [with <protocol>] [<id>] [; <timestamp>]
        const patterns = [
            /from\s+([^\s(\[]+)(?:\s*\(([^)]+)\))?/i,
            /by\s+([^\s]+)/i,
            /via\s+([^\s]+)/i,
            /with\s+([^\s]+)/i,
            /id\s+([^\s;]+)/i,
            /;\s*(.+)$/i
        ];

        const fullMatch = header.match(/from\s+([^\s(]+)(?:\s*\(([^)]+)\))?\s+by\s+([^\s]+)(?:\s+via\s+([^\s]+))?\s+with\s+([^\s;]+)?(?:\s+id\s+([^\s;]+))?\s*;\s*(.+)/i);
        
        if (fullMatch) {
            hop.from = { host: fullMatch[1], ip: fullMatch[2] || null };
            hop.by = fullMatch[3];
            hop.via = fullMatch[4] || null;
            hop.with = fullMatch[5] || null;
            hop.id = fullMatch[6] || null;
            hop.timestamp = this.parseTimestamp(fullMatch[7]);
        } else {
            // Fallback: try individual patterns
            const fromMatch = header.match(/from\s+([^\s(]+)/i);
            if (fromMatch) hop.from = { host: fromMatch[1] };

            const byMatch = header.match(/by\s+([^\s]+)/i);
            if (byMatch) hop.by = byMatch[1];

            const viaMatch = header.match(/via\s+([^\s;]+)/i);
            if (viaMatch) hop.via = viaMatch[1].trim();

            const withMatch = header.match(/with\s+([^\s;]+)/i);
            if (withMatch) hop.with = withMatch[1].trim();

            const idMatch = header.match(/id\s+([^\s;]+)/i);
            if (idMatch) hop.id = idMatch[1].trim();

            const dateMatch = header.match(/;\s*(.+)$/i);
            if (dateMatch) hop.timestamp = this.parseTimestamp(dateMatch[1]);
        }

        return hop;
    },

    /**
     * Parse various timestamp formats
     */
    parseTimestamp(dateStr) {
        if (!dateStr) return null;

        const str = dateStr.trim();
        
        // Try RFC 2822 format: "Thu, 26 Mar 2026 23:15:00 +0200"
        let date = new Date(str);
        if (!isNaN(date.getTime())) {
            return date;
        }

        // Try common formats
        const formats = [
            /(\d{1,2})\s+(\w+)\s+(\d{4})\s+(\d{2}:\d{2}:\d{2})/,
            /(\w+),\s+(\d+)\s+(\w+)\s+(\d+)\s+(\d+:\d+:\d+)/
        ];

        for (const format of formats) {
            const match = str.match(format);
            if (match) {
                date = new Date(str);
                if (!isNaN(date.getTime())) {
                    return date;
                }
            }
        }

        return null;
    },

    /**
     * Calculate delays between mail hops
     */
    calculateDelays(hops) {
        // Hops are currently ordered oldest to newest (from parsing order)
        // We want to keep this order (first hop to last hop)
        const ordered = [...hops];

        for (let i = 1; i < ordered.length; i++) {
            const current = ordered[i];
            const previous = ordered[i - 1];

            if (current.timestamp && previous.timestamp) {
                const delayMs = current.timestamp - previous.timestamp;
                current.delay = this.formatDelay(delayMs);
            }
        }

        return ordered; // Return oldest to newest (first to last)
    },

    /**
     * Format delay for display
     */
    formatDelay(ms) {
        if (ms < 0) return { text: 'Invalid', severity: 'unknown' };
        
        const seconds = Math.floor(ms / 1000);
        const minutes = Math.floor(seconds / 60);
        const hours = Math.floor(minutes / 60);
        const days = Math.floor(hours / 24);

        let text, severity;

        if (days > 0) {
            text = `${days}d ${hours % 24}h`;
            severity = days > 1 ? 'very-slow' : 'slow';
        } else if (hours > 0) {
            text = `${hours}h ${minutes % 60}m`;
            severity = hours > 6 ? 'slow' : 'normal';
        } else if (minutes > 0) {
            text = `${minutes}m ${seconds % 60}s`;
            severity = minutes > 30 ? 'slow' : minutes > 5 ? 'normal' : 'fast';
        } else {
            text = `${seconds}s`;
            severity = seconds > 60 ? 'slow' : 'fast';
        }

        return { ms, text, severity };
    },

    /**
     * Extract spam indicators
     */
    extractSpamIndicators(headers) {
        const indicators = [];

        // Check for missing authentication
        if (!headers['authentication-results'] && !headers['received-spf']) {
            indicators.push({
                type: 'Missing Authentication',
                level: 'medium',
                description: 'No SPF, DKIM, or DMARC authentication results found'
            });
        }

        // Check for suspicious subjects
        const subject = headers['subject'] || '';
        const suspiciousPatterns = [
            { pattern: /urgent|immediate|action required/i, name: 'Urgency language' },
            { pattern: /\b(free|winner|lottery|prize|claim)\b/i, name: 'Promotional/spam keywords' },
            { pattern: /[A-Z]{5,}/i, name: 'Excessive capitalization' },
            { pattern: /\b(bitcoin|crypto|wallet|transfer)\b/i, name: 'Financial keywords' }
        ];

        for (const { pattern, name } of suspiciousPatterns) {
            if (pattern.test(subject)) {
                indicators.push({
                    type: name,
                    level: 'medium',
                    description: `Subject line contains: "${pattern.exec(subject)[0]}"`
                });
            }
        }

        // Check for missing or suspicious Return-Path
        if (!headers['return-path']) {
            indicators.push({
                type: 'Missing Return-Path',
                level: 'low',
                description: 'No Return-Path header - may be harder to trace bounces'
            });
        }

        // Check for external originating server
        const from = headers['from'] || '';
        const replyTo = headers['reply-to'] || '';
        
        if (replyTo && !replyTo.includes(from.match(/@([^>]+)/)?.[1] || '')) {
            indicators.push({
                type: 'Mismatched Reply-To',
                level: 'medium',
                description: 'Reply-To domain differs from From domain'
            });
        }

        // Check for suspicious Received headers (too many hops)
        const receivedCount = Object.keys(headers).filter(k => k === 'received').length;
        if (receivedCount > 15) {
            indicators.push({
                type: 'Excessive Mail Hops',
                level: 'medium',
                description: `Email passed through ${receivedCount} servers - may indicate forwarding or relay`
            });
        }

        // Check for known malicious patterns
        const xOriginatingIP = headers['x-originating-ip'] || '';
        if (xOriginatingIP && /\[?(188\.|91\.|5\.)/.test(xOriginatingIP)) {
            // This is a placeholder - real implementation would check against threat feeds
            indicators.push({
                type: 'Suspicious Origin IP',
                level: 'high',
                description: 'Email originated from a known suspicious IP range'
            });
        }

        // Calculate overall spam score
        const score = indicators.reduce((acc, ind) => {
            return acc + (ind.level === 'high' ? 3 : ind.level === 'medium' ? 2 : 1);
        }, 0);

        const overallLevel = score > 10 ? 'high' : score > 5 ? 'medium' : 'low';

        return {
            indicators,
            overallLevel,
            score
        };
    },

    /**
     * Extract security headers
     */
    extractSecurityHeaders(headers) {
        const security = {};

        const securityHeaders = {
            'strict-transport-security': {
                name: 'Strict-Transport-Security (HSTS)',
                description: 'Forces HTTPS connections',
                good: 'max-age'
            },
            'content-security-policy': {
                name: 'Content-Security-Policy (CSP)',
                description: 'Prevents XSS and injection attacks',
                good: 'default-src'
            },
            'x-content-type-options': {
                name: 'X-Content-Type-Options',
                description: 'Prevents MIME type sniffing',
                good: 'nosniff'
            },
            'x-frame-options': {
                name: 'X-Frame-Options',
                description: 'Prevents clickjacking',
                good: 'DENY'
            },
            'x-xss-protection': {
                name: 'X-XSS-Protection',
                description: 'Legacy XSS filter (deprecated)',
                good: '1'
            },
            'referrer-policy': {
                name: 'Referrer-Policy',
                description: 'Controls referrer information',
                good: 'strict-origin'
            },
            'permissions-policy': {
                name: 'Permissions-Policy',
                description: 'Controls browser features',
                good: 'geolocation'
            },
            'arc-authentication-results': {
                name: 'ARC-Authentication-Results',
                description: 'Authenticated Received Chain',
                good: 'pass'
            },
            'arc-message-signature': {
                name: 'ARC-Message-Signature',
                description: 'ARC message integrity',
                good: 'd='
            },
            'arc-seal': {
                name: 'ARC-Seal',
                description: 'ARC chain seal',
                good: 'd='
            }
        };

        for (const [headerKey, config] of Object.entries(securityHeaders)) {
            const value = headers[headerKey.toLowerCase()] || headers[headerKey];
            if (value) {
                const lowerValue = value.toLowerCase();
                const hasGoodValue = config.good && lowerValue.includes(config.good.toLowerCase());
                
                security[config.name] = {
                    present: true,
                    value: value,
                    status: hasGoodValue ? 'pass' : 'warn',
                    description: config.description
                };
            } else {
                security[config.name] = {
                    present: false,
                    value: null,
                    status: 'missing',
                    description: config.description
                };
            }
        }

        // Calculate overall score
        const presentCount = Object.values(security).filter(s => s.present).length;
        const passCount = Object.values(security).filter(s => s.status === 'pass').length;
        const total = Object.keys(security).length;

        return {
            headers: security,
            presentCount,
            passCount,
            total,
            score: Math.round((passCount / total) * 100)
        };
    },

    /**
     * Extract basic header info
     */
    extractBasicInfo(headers) {
        const info = {};

        const fields = {
            'from': 'From',
            'to': 'To',
            'cc': 'CC',
            'bcc': 'BCC',
            'subject': 'Subject',
            'date': 'Date',
            'message-id': 'Message-ID',
            'return-path': 'Return-Path',
            'reply-to': 'Reply-To',
            'errors-to': 'Errors-To',
            'x-mailer': 'X-Mailer',
            'x优先级': 'Priority',
            'x-priority': 'Priority',
            'importance': 'Importance',
            'list-id': 'List-ID',
            'list-unsubscribe': 'Unsubscribe'
        };

        for (const [headerKey, label] of Object.entries(fields)) {
            const value = headers[headerKey.toLowerCase()] || headers[headerKey] || headers[label.toLowerCase()];
            if (value) {
                info[label] = value;
            }
        }

        return info;
    },

    /**
     * Full analysis of email headers
     */
    analyze(headersText) {
        try {
            const headers = this.parse(headersText);

            return {
                success: true,
                data: {
                    basic: this.extractBasicInfo(headers),
                    authentication: this.extractAuthentication(headers),
                    mailFlow: this.extractMailFlow(headers),
                    spamIndicators: this.extractSpamIndicators(headers),
                    securityHeaders: this.extractSecurityHeaders(headers),
                    rawHeaders: headers,
                    metadata: {
                        totalHeaders: Object.keys(headers).length,
                        analyzedAt: new Date().toISOString(),
                        clientSide: true
                    }
                }
            };
        } catch (error) {
            return {
                success: false,
                error: error.message || 'Failed to parse email headers'
            };
        }
    }
};

// Make available globally
window.ClientAnalyzer = ClientAnalyzer;
