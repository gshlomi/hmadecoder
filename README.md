# HMADecoder

**Email Header Analyzer** — Decode email headers instantly. Uncover authentication results, trace mail flow, and detect potential threats.

![HMADecoder](https://img.shields.io/badge/status-live-brightgreen) ![License](https://img.shields.io/badge/license-MIT-blue) ![Platform](https://img.shields.io/badge/platform-Vercel-000000)

## Features

- **RFC 5322 Header Parsing** — Extract and parse standard email headers
- **Authentication Analysis** — SPF, DKIM, and DMARC verification results
- **Mail Flow Visualization** — Hop-by-hop trace with timestamps and delays
- **Spam Detection** — Identify suspicious patterns and indicators
- **Dark/Light Mode** — Modern, responsive design
- **Privacy First** — Client-side analysis runs entirely in your browser
- **Telegram Integration** — Connect to @GoldyAI_Bot for advanced analysis

## Quick Start

### Option 1: Use the Live Website

Visit **[hmadecoder.vercel.app](https://hmadecoder.vercel.app)** to start analyzing email headers immediately.

### Option 2: Run Locally

```bash
# Clone the repository
git clone https://github.com/gshlomi/hmadecoder-web.git
cd hmadecoder-web

# Serve with any static file server
npx serve .

# Or use Python
python -m http.server 8080

# Or use PHP
php -S localhost:8080
```

## How to Get Email Headers

### Gmail
1. Open the email
2. Click the three dots (More) in the top right
3. Select "Show original"

### Outlook (Web)
1. Open the email
2. Click the three dots (More actions)
3. Select "View" > "View message source"

### Apple Mail
1. Open the email
2. View menu → Message → Raw Source

### Thunderbird
1. Open the email
2. View menu → Headers → All

## Usage

1. **Paste headers** into the textarea
2. **Choose analysis mode**:
   - **Client-side (Private)** — All processing happens locally in your browser
   - **Server-side (Full Analysis)** — Extended analysis with threat intelligence
3. **Click "Analyze Headers"** or press `Ctrl/Cmd + Enter`
4. **Review results** — Expand sections to see detailed findings

## Deployment

### Deploy to Vercel

```bash
# Install Vercel CLI
npm i -g vercel

# Login
vercel login

# Deploy
vercel deploy

# Or deploy to team
vercel deploy --team=your-team
```

### Deploy to Netlify

```bash
# Install Netlify CLI
npm i -g netlify-cli

# Deploy
netlify deploy --prod --dir=.
```

### GitHub Pages

1. Fork this repository
2. Enable GitHub Pages in Settings → Pages
3. Select `main` branch and `/ (root)` folder

## Project Structure

```
hmadecoder-web/
├── index.html          # Main landing page
├── css/
│   └── style.css       # Styles (dark/light mode)
├── js/
│   ├── client-analyzer.js  # RFC 5322 parser
│   ├── server-analyzer.js  # API integration
│   └── app.js          # Main application logic
├── vercel.json         # Vercel configuration
├── README.md           # This file
└── PROJECT.md          # Detailed project documentation
```

## API

The server-side analysis endpoint accepts POST requests:

```bash
curl -X POST https://hmadecoder.vercel.app/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"headers": "From: test@example.com\nTo: recipient@example.com"}'
```

### Response Format

```json
{
  "success": true,
  "data": {
    "basic": { ... },
    "authentication": {
      "spf": { "status": "pass", "detail": "..." },
      "dkim": { "status": "pass", "detail": "..." },
      "dmarc": { "status": "pass", "detail": "..." }
    },
    "mailFlow": [ ... ],
    "spamIndicators": { ... }
  }
}
```

## Telegram Bot

Get advanced email analysis through Telegram:

1. Open [@GoldyAI_Bot](https://t.me/GoldyAI_Bot)
2. Send your email headers
3. Receive detailed analysis with threat intelligence

## Contributing

Contributions are welcome! Please read our contributing guidelines before submitting PRs.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing`)
5. Open a Pull Request

## License

MIT License - see [LICENSE](LICENSE) for details.

## Related Projects

- [OpenClaw](https://github.com/openclaw) - The AI assistant framework
- [GoldyAI](https://github.com/gshlomi) - Personal AI assistant

## Support

- **Issues**: [GitHub Issues](https://github.com/gshlomi/hmadecoder-web/issues)
- **Telegram**: [@GoldyAI_Bot](https://t.me/GoldyAI_Bot)

---

Built with ❤️ by [Shlomi Goldschmiedt](https://github.com/gshlomi)
