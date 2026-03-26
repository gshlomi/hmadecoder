/**
 * Server-side Email Header Analyzer
 * Calls OpenClaw MCP endpoint for full analysis
 */

const ServerAnalyzer = {
    /**
     * API endpoint for server-side analysis
     * In production, this would be configured via environment variables
     */
    apiEndpoint: '/api/analyze',

    /**
     * Analyze headers using the server-side OpenClaw MCP
     */
    async analyze(headersText) {
        try {
            // Show loading state
            this.setLoading(true);

            // Try to call the server-side API
            const response = await fetch(this.apiEndpoint, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ headers: headersText })
            });

            if (!response.ok) {
                throw new Error(`Server responded with ${response.status}`);
            }

            const result = await response.json();
            return {
                success: true,
                data: this.transformResponse(result)
            };

        } catch (error) {
            // If API not available, fall back to client-side with enhanced info
            console.warn('Server analysis unavailable, using client-side fallback:', error.message);
            return this.fallbackAnalysis(headersText);
        } finally {
            this.setLoading(false);
        }
    },

    /**
     * Fallback to client-side analysis with server-side-style metadata
     */
    fallbackAnalysis(headersText) {
        const clientResult = window.ClientAnalyzer.analyze(headersText);
        
        if (clientResult.success) {
            // Add server-side style metadata
            clientResult.data.metadata = {
                ...clientResult.data.metadata,
                serverSide: false,
                enhancedAnalysis: false,
                fallbackMode: true,
                message: 'Server-side analysis unavailable. Using client-side analysis with basic features.'
            };

            // Add enhanced information that would come from server
            clientResult.data.enhanced = this.getEnhancedInfo(clientResult.data);
        }

        return clientResult;
    },

    /**
     * Get enhanced analysis info
     */
    getEnhancedInfo(data) {
        const enhanced = {
            provider: null,
            riskScore: 0,
            threatIntel: null,
            recommendations: []
        };

        // Try to identify email provider from mail flow
        const mailFlow = data.mailFlow || [];
        for (const hop of mailFlow) {
            const by = (hop.by || '').toLowerCase();
            const from = (hop.from?.host || '').toLowerCase();

            if (by.includes('google') || by.includes('gmail') || from.includes('google')) {
                enhanced.provider = 'Google Workspace / Gmail';
                enhanced.threatIntel = this.getGmailThreatIntel(data);
                break;
            } else if (by.includes('microsoft') || by.includes('outlook') || by.includes('protection')) {
                enhanced.provider = 'Microsoft 365 / Outlook';
                enhanced.threatIntel = this.getMicrosoftThreatIntel(data);
                break;
            } else if (by.includes('yahoo') || by.includes('ymail')) {
                enhanced.provider = 'Yahoo Mail';
                break;
            }
        }

        // Calculate risk score based on various factors
        enhanced.riskScore = this.calculateRiskScore(data);

        // Generate recommendations
        enhanced.recommendations = this.generateRecommendations(data, enhanced);

        return enhanced;
    },

    /**
     * Gmail-specific threat intelligence
     */
    getGmailThreatIntel(data) {
        const intel = {
            features: [],
            protections: []
        };

        // Check what Gmail protections are active
        const auth = data.authentication;
        
        if (auth?.spf?.status === 'pass') {
            intel.protections.push('SPF validation passed');
        }
        if (auth?.dkim?.status === 'pass') {
            intel.protections.push('DKIM signature validated');
        }
        if (auth?.dmarc?.status === 'pass') {
            intel.protections.push('DMARC policy enforced');
        }

        // Gmail-specific indicators
        const mailFlow = data.mailFlow || [];
        const lastHop = mailFlow[0];
        
        if (lastHop?.by?.includes('gmail.com')) {
            intel.features.push('Processed by Gmail mail servers');
        }

        return intel;
    },

    /**
     * Microsoft 365-specific threat intelligence
     */
    getMicrosoftThreatIntel(data) {
        const intel = {
            features: [],
            protections: []
        };

        const auth = data.authentication;

        // Check Microsoft-specific headers
        const headers = data.rawHeaders || {};
        
        if (headers['x-microsoft-antispam']) {
            intel.features.push('Microsoft anti-spam processing applied');
        }
        if (headers['x-exchange-spoofing-detected'] === 'true') {
            intel.protections.push('Exchange spoofing detection active');
        }

        // Check for Office 365 ATP indicators
        if (headers['x-ms-exchange-atp-enabled'] === 'true') {
            intel.protections.push('Advanced Threat Protection enabled');
        }

        if (headers['x-ms-exchange-atp-exemptfromheaderchecks'] === 'true') {
            intel.features.push('ATP exempt from header checks');
        }

        return intel;
    },

    /**
     * Calculate overall risk score (0-100)
     */
    calculateRiskScore(data) {
        let score = 0;

        // Missing authentication
        const auth = data.authentication;
        if (!auth?.spf || auth.spf.status !== 'pass') score += 25;
        if (!auth?.dkim || auth.dkim.status !== 'pass') score += 25;
        if (!auth?.dmarc || auth.dmarc.status !== 'pass') score += 20;

        // Spam indicators
        const spam = data.spamIndicators;
        if (spam?.overallLevel === 'high') score += 30;
        else if (spam?.overallLevel === 'medium') score += 15;

        // Mail flow anomalies
        const mailFlow = data.mailFlow || [];
        if (mailFlow.length > 10) score += 10;

        // Cap at 100
        return Math.min(100, score);
    },

    /**
     * Generate recommendations based on analysis
     */
    generateRecommendations(data, enhanced) {
        const recs = [];
        const auth = data.authentication;

        // Authentication recommendations
        if (!auth?.spf || auth.spf.status !== 'pass') {
            recs.push({
                priority: 'high',
                title: 'SPF Check Failed',
                description: 'The sender\'s mail server is not authorized to send for this domain. This may indicate spoofing.'
            });
        }

        if (!auth?.dkim || auth.dkim.status !== 'pass') {
            recs.push({
                priority: 'high',
                title: 'DKIM Signature Invalid',
                description: 'Email was not cryptographically signed by the sender\'s domain. Cannot verify integrity.'
            });
        }

        if (!auth?.dmarc || auth.dmarc.status !== 'pass') {
            recs.push({
                priority: 'high',
                title: 'DMARC Policy Failed',
                description: 'Domain\'s email authentication policy was not satisfied. Higher risk of phishing/spoofing.'
            });
        }

        // Provider-specific recommendations
        if (enhanced.provider?.includes('Microsoft')) {
            recs.push({
                priority: 'medium',
                title: 'Microsoft 365 Environment',
                description: 'This email was processed by Microsoft email infrastructure. Check Microsoft Secure Score for additional insights.'
            });
        }

        // Risk-based recommendations
        if (enhanced.riskScore > 50) {
            recs.push({
                priority: 'high',
                title: 'High Risk Score Detected',
                description: 'Multiple risk factors detected. Exercise caution before clicking links or downloading attachments.'
            });
        }

        return recs;
    },

    /**
     * Transform API response to standard format
     */
    transformResponse(apiResponse) {
        // This would transform the OpenClaw API response to our standard format
        // For now, just pass through
        return apiResponse;
    },

    /**
     * Set loading state on analyze button
     */
    setLoading(loading) {
        const btn = document.getElementById('analyzeBtn');
        if (btn) {
            if (loading) {
                btn.classList.add('loading');
                btn.disabled = true;
            } else {
                btn.classList.remove('loading');
                btn.disabled = false;
            }
        }
    }
};

// Make available globally
window.ServerAnalyzer = ServerAnalyzer;
