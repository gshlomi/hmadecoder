/**
 * HMADecoder - Main Application Logic
 */

(function() {
    'use strict';

    // State
    let currentAnalysis = null;
    let isServerMode = false;

    // DOM Elements
    const elements = {
        headersInput: document.getElementById('headersInput'),
        clearBtn: document.getElementById('clearBtn'),
        modeToggle: document.getElementById('modeToggle'),
        analyzeBtn: document.getElementById('analyzeBtn'),
        resultsSection: document.getElementById('resultsSection'),
        resultsContent: document.getElementById('resultsContent'),
        copyBtn: document.getElementById('copyBtn'),
        themeToggle: document.getElementById('themeToggle')
    };

    /**
     * Initialize the application
     */
    function init() {
        setupEventListeners();
        loadThemePreference();
        updateModeUI();
        setBuildDate();
    }

    /**
     * Set build date in footer
     */
    function setBuildDate() {
        const buildEl = document.getElementById('buildDate');
        if (buildEl) {
            // Use the actual build/deploy time from Vercel or fallback to current time
            const buildTime = new Date();
            buildEl.textContent = buildTime.toLocaleString('en-US', {
                year: 'numeric',
                month: 'short',
                day: 'numeric',
                hour: '2-digit',
                minute: '2-digit',
                timeZoneName: 'short'
            });
        }
    }

    /**
     * Setup event listeners
     */
    function setupEventListeners() {
        // Clear button
        elements.clearBtn.addEventListener('click', clearInput);

        // Analyze button
        elements.analyzeBtn.addEventListener('click', analyzeHeaders);

        // Mode toggle
        elements.modeToggle.addEventListener('change', handleModeToggle);

        // Copy button
        elements.copyBtn.addEventListener('click', copyResults);

        // Theme toggle
        elements.themeToggle.addEventListener('click', toggleTheme);

        // Keyboard shortcuts
        document.addEventListener('keydown', handleKeyboard);

        // Show/hide clear button on input (no auto-resize - fixed height)
        elements.headersInput.addEventListener('input', () => {
            elements.clearBtn.style.opacity = elements.headersInput.value ? '1' : '0';
        });
    }

    /**
     * Handle keyboard shortcuts
     */
    function handleKeyboard(e) {
        // Ctrl/Cmd + Enter to analyze
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
            e.preventDefault();
            analyzeHeaders();
        }

        // Escape to clear
        if (e.key === 'Escape' && document.activeElement === elements.headersInput) {
            clearInput();
        }
    }

    /**
     * Clear input field
     */
    function clearInput() {
        elements.headersInput.value = '';
        elements.clearBtn.style.opacity = '0';
        elements.headersInput.focus();
    }

    // Removed autoResize - textarea now has fixed height

    /**
     * Handle mode toggle change
     */
    function handleModeToggle() {
        isServerMode = elements.modeToggle.checked;
        updateModeUI();
    }

    /**
     * Update UI based on current mode
     */
    function updateModeUI() {
        const labels = document.querySelectorAll('.mode-label');
        if (isServerMode) {
            labels[0].style.color = 'var(--text-secondary)';
            labels[1].style.color = 'var(--accent-primary)';
        } else {
            labels[0].style.color = 'var(--accent-primary)';
            labels[1].style.color = 'var(--text-secondary)';
        }
    }

    /**
     * Analyze email headers
     */
    async function analyzeHeaders() {
        const headersText = elements.headersInput.value.trim();

        if (!headersText) {
            showError('Please paste email headers to analyze');
            return;
        }

        // Set loading state
        elements.analyzeBtn.classList.add('loading');
        elements.analyzeBtn.disabled = true;

        try {
            let result;

            if (isServerMode) {
                // Server-side analysis
                result = await ServerAnalyzer.analyze(headersText);
            } else {
                // Client-side analysis
                result = ClientAnalyzer.analyze(headersText);
            }

            if (result.success) {
                currentAnalysis = result.data;
                displayResults(result.data);
            } else {
                showError(result.error || 'Failed to analyze headers');
            }

        } catch (error) {
            console.error('Analysis error:', error);
            showError('An unexpected error occurred: ' + error.message);
        } finally {
            elements.analyzeBtn.classList.remove('loading');
            elements.analyzeBtn.disabled = false;
        }
    }

    /**
     * Display analysis results
     */
    function displayResults(data) {
        // Show results section
        elements.resultsSection.classList.add('visible');

        // Build results HTML
        let html = '';

        // Authentication Section
        html += buildAuthSection(data.authentication);

        // Mail Flow Section
        html += buildMailFlowSection(data.mailFlow);

        // Spam Indicators Section
        html += buildSpamSection(data.spamIndicators);

        // Security Headers Section
        html += buildSecurityHeadersSection(data.securityHeaders);

        // Enhanced Analysis (server-side only)
        if (data.enhanced) {
            html += buildEnhancedSection(data.enhanced);
        }

        // Basic Info Section
        html += buildBasicInfoSection(data.basic);

        // Raw Headers Section
        html += buildRawSection(data.rawHeaders);

        elements.resultsContent.innerHTML = html;

        // Setup collapsible sections
        setupCollapsibles();

        // Scroll to results
        elements.resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    /**
     * Build authentication results section
     */
    function buildAuthSection(auth) {
        const spf = auth?.spf;
        const dkim = auth?.dkim;
        const dmarc = auth?.dmarc;

        return `
            <div class="result-section">
                <div class="result-header" data-section="auth">
                    <div class="result-header-left">
                        <svg class="result-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                        </svg>
                        <span class="result-title">Authentication Results</span>
                    </div>
                    <svg class="chevron-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M6 9l6 6 6-6"/>
                    </svg>
                </div>
                <div class="result-body">
                    <div class="auth-results">
                        ${buildAuthItem('SPF', spf, 'Sender Policy Framework - Verifies sending server is authorized')}
                        ${buildAuthItem('DKIM', dkim, 'DomainKeys Identified Mail - Cryptographic signature verification')}
                        ${buildAuthItem('DMARC', dmarc, 'Domain-based Message Authentication - Aggregate policy check')}
                    </div>
                </div>
            </div>
        `;
    }

    /**
     * Build individual auth item
     */
    function buildAuthItem(name, data, description) {
        const status = data?.status || 'unknown';
        const statusClass = status === 'pass' ? 'pass' : status === 'fail' ? 'fail' : 'warn';
        const detail = data?.detail || 'No result';

        return `
            <div class="auth-item">
                <div class="auth-item-left">
                    <div class="auth-icon ${name.toLowerCase()}">${name.charAt(0)}</div>
                    <div>
                        <div class="auth-name">${name}</div>
                        <div class="auth-desc">${description}</div>
                    </div>
                </div>
                <div>
                    <span class="status-badge ${statusClass}">
                        <span class="status-dot"></span>
                        ${status.toUpperCase()}
                    </span>
                    <div class="auth-detail" style="margin-top: 0.5rem; font-size: 0.75rem; color: var(--text-tertiary); max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${escapeHtml(detail)}">
                        ${escapeHtml(detail)}
                    </div>
                </div>
            </div>
        `;
    }

    /**
     * Build mail flow section
     */
    function buildMailFlowSection(mailFlow) {
        if (!mailFlow || mailFlow.length === 0) {
            return `
                <div class="result-section">
                    <div class="result-header" data-section="mailflow">
                        <div class="result-header-left">
                            <svg class="result-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                <path d="M22 12h-4l-3 9L9 3l-3 9H2"/>
                            </svg>
                            <span class="result-title">Mail Flow</span>
                        </div>
                        <svg class="chevron-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M6 9l6 6 6-6"/>
                        </svg>
                    </div>
                    <div class="result-body">
                        <p style="color: var(--text-secondary);">No Received headers found in the email.</p>
                    </div>
                </div>
            `;
        }

        const hops = mailFlow.map(hop => buildHopHTML(hop)).join('');

        return `
            <div class="result-section">
                <div class="result-header" data-section="mailflow">
                    <div class="result-header-left">
                        <svg class="result-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M22 12h-4l-3 9L9 3l-3 9H2"/>
                        </svg>
                        <span class="result-title">Mail Flow</span>
                        <span class="status-badge info" style="margin-left: 0.5rem;">${mailFlow.length} hops</span>
                    </div>
                    <svg class="chevron-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M6 9l6 6 6-6"/>
                    </svg>
                </div>
                <div class="result-body">
                    <div class="mail-flow">
                        ${hops}
                    </div>
                </div>
            </div>
        `;
    }

    /**
     * Build single hop HTML
     */
    function buildHopHTML(hop) {
        const from = hop.from ? (hop.from.host || hop.from) : 'Unknown';
        const by = hop.by || 'Unknown';
        const timestamp = hop.timestamp ? formatDate(hop.timestamp) : 'Unknown time';
        const delay = hop.delay;
        
        const delayHTML = delay ? `
            <span class="hop-delay ${delay.severity}">
                ${delay.text}
            </span>
        ` : '';

        return `
            <div class="hop">
                <div class="hop-marker">${hop.index}</div>
                <div class="hop-content">
                    <div class="hop-server">${escapeHtml(from)} → ${escapeHtml(by)}</div>
                    <div class="hop-details">
                        ${hop.with ? `<div>via ${escapeHtml(hop.with)}</div>` : ''}
                        ${hop.from?.ip ? `<div>IP: ${escapeHtml(hop.from.ip)}</div>` : ''}
                        <div>${timestamp}</div>
                    </div>
                    ${delayHTML}
                </div>
            </div>
        `;
    }

    /**
     * Build spam indicators section
     */
    function buildSpamSection(spam) {
        if (!spam || !spam.indicators || spam.indicators.length === 0) {
            return `
                <div class="result-section">
                    <div class="result-header" data-section="spam">
                        <div class="result-header-left">
                            <svg class="result-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                <path d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/>
                            </svg>
                            <span class="result-title">Spam Indicators</span>
                        </div>
                        <svg class="chevron-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M6 9l6 6 6-6"/>
                        </svg>
                    </div>
                    <div class="result-body">
                        <div class="spam-indicators">
                            <div class="spam-item low">
                                <svg class="spam-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                    <path d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/>
                                </svg>
                                <div class="spam-text">
                                    <div class="spam-name">No Spam Indicators Found</div>
                                    <div class="spam-desc">Email appears clean based on available headers</div>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            `;
        }

        const items = spam.indicators.map(ind => `
            <div class="spam-item ${ind.level}">
                <svg class="spam-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    ${ind.level === 'high' 
                        ? '<path d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/>'
                        : '<path d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/>'}
                </svg>
                <div class="spam-text">
                    <div class="spam-name">${escapeHtml(ind.type)}</div>
                    <div class="spam-desc">${escapeHtml(ind.description)}</div>
                </div>
            </div>
        `).join('');

        const overallClass = spam.overallLevel === 'high' ? 'fail' : spam.overallLevel === 'medium' ? 'warn' : 'pass';

        return `
            <div class="result-section">
                <div class="result-header" data-section="spam">
                    <div class="result-header-left">
                        <svg class="result-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/>
                        </svg>
                        <span class="result-title">Spam Indicators</span>
                        <span class="status-badge ${overallClass}" style="margin-left: 0.5rem;">${spam.overallLevel.toUpperCase()}</span>
                    </div>
                    <svg class="chevron-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M6 9l6 6 6-6"/>
                    </svg>
                </div>
                <div class="result-body">
                    <div class="spam-indicators">
                        ${items}
                    </div>
                </div>
            </div>
        `;
    }

    /**
     * Build enhanced section (server-side only)
     */
    function buildEnhancedSection(enhanced) {
        let html = `
            <div class="result-section">
                <div class="result-header" data-section="enhanced">
                    <div class="result-header-left">
                        <svg class="result-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M13 10V3L4 14h7v7l9-11h-7z"/>
                        </svg>
                        <span class="result-title">Enhanced Analysis</span>
                        ${enhanced.provider ? `<span class="status-badge info" style="margin-left: 0.5rem;">${escapeHtml(enhanced.provider)}</span>` : ''}
                    </div>
                    <svg class="chevron-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M6 9l6 6 6-6"/>
                    </svg>
                </div>
                <div class="result-body">
        `;

        // Risk score
        if (enhanced.riskScore !== undefined) {
            const riskClass = enhanced.riskScore > 50 ? 'fail' : enhanced.riskScore > 25 ? 'warn' : 'pass';
            html += `
                <div style="margin-bottom: 1.5rem;">
                    <h4 style="font-size: 0.875rem; font-weight: 600; margin-bottom: 0.75rem;">Risk Score</h4>
                    <div style="display: flex; align-items: center; gap: 1rem;">
                        <div style="flex: 1; height: 8px; background: var(--bg-tertiary); border-radius: 4px; overflow: hidden;">
                            <div style="width: ${enhanced.riskScore}%; height: 100%; background: var(--status-${riskClass}); border-radius: 4px;"></div>
                        </div>
                        <span class="status-badge ${riskClass}">${enhanced.riskScore}/100</span>
                    </div>
                </div>
            `;
        }

        // Threat intel
        if (enhanced.threatIntel) {
            const ti = enhanced.threatIntel;
            if (ti.protections && ti.protections.length > 0) {
                html += `
                    <div style="margin-bottom: 1.5rem;">
                        <h4 style="font-size: 0.875rem; font-weight: 600; margin-bottom: 0.75rem;">Active Protections</h4>
                        <div style="display: flex; flex-wrap: wrap; gap: 0.5rem;">
                            ${ti.protections.map(p => `<span class="status-badge pass">${escapeHtml(p)}</span>`).join('')}
                        </div>
                    </div>
                `;
            }
        }

        // Recommendations
        if (enhanced.recommendations && enhanced.recommendations.length > 0) {
            html += `
                <div>
                    <h4 style="font-size: 0.875rem; font-weight: 600; margin-bottom: 0.75rem;">Recommendations</h4>
                    <div style="display: grid; gap: 0.75rem;">
                        ${enhanced.recommendations.map(rec => `
                            <div style="padding: 1rem; background: var(--bg-tertiary); border-radius: var(--radius-md); border-left: 3px solid ${rec.priority === 'high' ? 'var(--status-fail)' : 'var(--status-warn)'};">
                                <div style="font-weight: 600; margin-bottom: 0.25rem;">${escapeHtml(rec.title)}</div>
                                <div style="font-size: 0.8125rem; color: var(--text-secondary);">${escapeHtml(rec.description)}</div>
                            </div>
                        `).join('')}
                    </div>
                </div>
            `;
        }

        html += `
                </div>
            </div>
        `;

        return html;
    }

    /**
     * Build security headers section
     */
    function buildSecurityHeadersSection(security) {
        if (!security || !security.headers || security.total === 0) {
            return '';
        }

        const headers = Object.entries(security.headers);
        
        const scoreBadge = security.score >= 80 ? 'pass' : security.score >= 50 ? 'warn' : 'fail';

        const rows = headers.map(([name, data]) => {
            const statusClass = data.status === 'pass' ? 'pass' : data.status === 'missing' ? 'fail' : 'warn';
            const statusLabel = data.status === 'pass' ? 'Present' : data.status === 'missing' ? 'Missing' : 'Present (Weak)';
            
            return `
                <div class="security-header-item">
                    <div class="security-header-left">
                        <div class="security-header-name">${escapeHtml(name)}</div>
                        <div class="security-header-desc">${escapeHtml(data.description)}</div>
                    </div>
                    <div class="security-header-right">
                        <span class="status-badge ${statusClass}">
                            <span class="status-dot"></span>
                            ${statusLabel}
                        </span>
                        ${data.value ? `
                            <div class="security-header-value" title="${escapeHtml(data.value)}">
                                ${escapeHtml(data.value.substring(0, 80))}${data.value.length > 80 ? '...' : ''}
                            </div>
                        ` : ''}
                    </div>
                </div>
            `;
        }).join('');

        return `
            <div class="result-section">
                <div class="result-header" data-section="security">
                    <div class="result-header-left">
                        <svg class="result-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                        </svg>
                        <span class="result-title">Security Headers</span>
                        <span class="status-badge ${scoreBadge}" style="margin-left: 0.5rem;">Score: ${security.score}%</span>
                    </div>
                    <svg class="chevron-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M6 9l6 6 6-6"/>
                    </svg>
                </div>
                <div class="result-body">
                    <div class="security-headers-grid">
                        ${rows}
                    </div>
                    <div style="margin-top: 1rem; padding: 0.75rem; background: var(--bg-tertiary); border-radius: var(--radius-md); font-size: 0.8125rem; color: var(--text-secondary);">
                        <strong>Summary:</strong> ${security.presentCount} of ${security.total} security headers present (${security.passCount} properly configured)
                    </div>
                </div>
            </div>
        `;
    }

    /**
     * Build basic info section
     */
    function buildBasicInfoSection(basic) {
        if (!basic || Object.keys(basic).length === 0) {
            return '';
        }

        const items = Object.entries(basic)
            .filter(([key]) => !['Subject', 'Date'].includes(key))
            .slice(0, 6);

        if (items.length === 0) {
            return '';
        }

        const rows = items.map(([key, value]) => `
            <tr>
                <td style="font-weight: 500; color: var(--text-secondary); padding: 0.5rem 0; vertical-align: top; width: 120px;">${escapeHtml(key)}</td>
                <td style="padding: 0.5rem 0; word-break: break-all;">${escapeHtml(String(value))}</td>
            </tr>
        `).join('');

        return `
            <div class="result-section">
                <div class="result-header" data-section="basic">
                    <div class="result-header-left">
                        <svg class="result-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/>
                        </svg>
                        <span class="result-title">Header Details</span>
                    </div>
                    <svg class="chevron-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M6 9l6 6 6-6"/>
                    </svg>
                </div>
                <div class="result-body">
                    <table style="width: 100%;">
                        ${rows}
                    </table>
                </div>
            </div>
        `;
    }

    /**
     * Build raw headers section
     */
    function buildRawSection(rawHeaders) {
        const formatted = Object.entries(rawHeaders)
            .map(([key, value]) => `${key}: ${value}`)
            .join('\n');

        return `
            <div class="result-section">
                <div class="result-header" data-section="raw">
                    <div class="result-header-left">
                        <svg class="result-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4"/>
                        </svg>
                        <span class="result-title">Raw Headers</span>
                    </div>
                    <svg class="chevron-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M6 9l6 6 6-6"/>
                    </svg>
                </div>
                <div class="result-body">
                    <div class="raw-headers">${escapeHtml(formatted)}</div>
                </div>
            </div>
        `;
    }

    /**
     * Setup collapsible sections
     */
    function setupCollapsibles() {
        const headers = document.querySelectorAll('.result-header');
        
        headers.forEach(header => {
            header.addEventListener('click', () => {
                const isOpen = header.classList.contains('open');
                
                // Close all
                headers.forEach(h => h.classList.remove('open'));
                
                // Toggle clicked
                if (!isOpen) {
                    header.classList.add('open');
                }
            });
        });

        // Open first section by default
        if (headers.length > 0) {
            headers[0].classList.add('open');
        }
    }

    /**
     * Show error message
     */
    function showError(message) {
        elements.resultsSection.classList.add('visible');
        elements.resultsContent.innerHTML = `
            <div class="error-message">
                <strong>Analysis Error</strong>
                ${escapeHtml(message)}
            </div>
        `;
    }

    /**
     * Copy results to clipboard
     */
    async function copyResults() {
        if (!currentAnalysis) return;

        try {
            // Format results as text
            const text = formatResultsAsText(currentAnalysis);
            
            await navigator.clipboard.writeText(text);
            
            // Show copied feedback
            elements.copyBtn.classList.add('copied');
            elements.copyBtn.querySelector('span').textContent = 'Copied!';
            
            setTimeout(() => {
                elements.copyBtn.classList.remove('copied');
                elements.copyBtn.querySelector('span').textContent = 'Copy Results';
            }, 2000);
        } catch (error) {
            console.error('Failed to copy:', error);
        }
    }

    /**
     * Format results as plain text
     */
    function formatResultsAsText(data) {
        let text = 'HMADecoder - Email Header Analysis\n';
        text += '='.repeat(40) + '\n\n';

        // Authentication
        text += 'AUTHENTICATION RESULTS\n';
        text += '-'.repeat(20) + '\n';
        const auth = data.authentication;
        text += `SPF:  ${auth?.spf?.status?.toUpperCase() || 'N/A'}\n`;
        text += `DKIM: ${auth?.dkim?.status?.toUpperCase() || 'N/A'}\n`;
        text += `DMARC: ${auth?.dmarc?.status?.toUpperCase() || 'N/A'}\n\n`;

        // Mail Flow
        text += 'MAIL FLOW\n';
        text += '-'.repeat(20) + '\n';
        const hops = data.mailFlow || [];
        hops.forEach(hop => {
            const from = hop.from?.host || 'Unknown';
            const by = hop.by || 'Unknown';
            text += `${hop.index}. ${from} → ${by}`;
            if (hop.delay) text += ` (${hop.delay.text})`;
            text += '\n';
        });
        text += '\n';

        // Spam Indicators
        text += 'SPAM INDICATORS\n';
        text += '-'.repeat(20) + '\n';
        const spam = data.spamIndicators || {};
        text += `Overall Level: ${spam.overallLevel?.toUpperCase() || 'N/A'}\n`;
        if (spam.indicators?.length > 0) {
            spam.indicators.forEach(ind => {
                text += `[${ind.level.toUpperCase()}] ${ind.type}: ${ind.description}\n`;
            });
        }
        text += '\n';

        // Enhanced (server-side)
        if (data.enhanced) {
            text += 'ENHANCED ANALYSIS\n';
            text += '-'.repeat(20) + '\n';
            if (data.enhanced.provider) text += `Provider: ${data.enhanced.provider}\n`;
            if (data.enhanced.riskScore !== undefined) text += `Risk Score: ${data.enhanced.riskScore}/100\n`;
        }

        text += '\n' + '='.repeat(40) + '\n';
        text += 'Generated by HMADecoder\n';

        return text;
    }

    /**
     * Toggle theme
     */
    function toggleTheme() {
        const current = document.documentElement.getAttribute('data-theme');
        const next = current === 'light' ? 'dark' : 'light';
        
        document.documentElement.setAttribute('data-theme', next);
        localStorage.setItem('hmadecoder-theme', next);
    }

    /**
     * Load theme preference
     */
    function loadThemePreference() {
        const saved = localStorage.getItem('hmadecoder-theme');
        if (saved) {
            document.documentElement.setAttribute('data-theme', saved);
        } else {
            // Default to dark
            document.documentElement.setAttribute('data-theme', 'dark');
        }
    }

    /**
     * Format date for display
     */
    function formatDate(date) {
        if (!date) return 'Unknown';
        const d = date instanceof Date ? date : new Date(date);
        if (isNaN(d.getTime())) return 'Unknown';
        
        return d.toLocaleString('en-US', {
            month: 'short',
            day: 'numeric',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit'
        });
    }

    /**
     * Escape HTML to prevent XSS
     */
    function escapeHtml(text) {
        if (!text) return '';
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }

    // Initialize when DOM is ready
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

})();
