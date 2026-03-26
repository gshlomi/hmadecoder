# PROJECT.md — HMADecoder Technical Documentation

## Overview

HMADecoder (Header Mail Analyzer Decoder) is a web-based email header analysis tool that helps security professionals, IT administrators, and curious users understand email authentication, trace mail delivery paths, and identify potential threats.

## Technical Architecture

### Client-Side Analysis (Default)

The default analysis mode runs entirely in the browser using vanilla JavaScript:

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  User Input     │────▶│  ClientAnalyzer │────▶│  Render Results │
│  (Headers)      │     │  (RFC 5322)     │     │  (DOM)          │
└─────────────────┘     └──────────────────┘     └─────────────────┘
```

**Advantages:**
- No data leaves the browser
- Instant analysis
- Works offline after first load
- No API rate limits

### Server-Side Analysis (Extended)

When enabled, the tool calls the OpenClaw MCP endpoint for enhanced analysis:

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  User Input     │────▶│  ServerAnalyzer  │────▶│  OpenClaw MCP   │
│  (Headers)      │     │  (API Client)    │     │  (AI Analysis)  │
└─────────────────┘     └──────────────────┘     └─────────────────┘
                            │
                            ▼
                      ┌─────────────────┐
                      │  Enhanced       │
                      │  Results        │
                      └─────────────────┘
```

## Key Components

### 1. ClientAnalyzer (`js/client-analyzer.js`)

Responsible for parsing email headers according to RFC 5322.

**Main Functions:**

| Function | Description |
|----------|-------------|
| `parse(headersText)` | Parse raw headers into key-value object |
| `extractAuthentication(headers)` | Extract SPF, DKIM, DMARC results |
| `extractMailFlow(headers)` | Build hop-by-hop mail path |
| `extractSpamIndicators(headers)` | Identify suspicious patterns |
| `analyze(headersText)` | Full analysis pipeline |

**RFC 5322 Compliance:**

The parser handles:
- Folded headers (line continuations with whitespace)
- Case-insensitive header names
- Quoted values
- Comment extraction
- Multiple header instances

### 2. ServerAnalyzer (`js/server-analyzer.js`)

Handles communication with the OpenClaw MCP endpoint.

**Features:**
- Automatic fallback to client-side analysis
- Provider detection (Google, Microsoft, Yahoo)
- Risk scoring algorithm
- Recommendation engine

### 3. App (`js/app.js`)

Main application controller handling UI interactions.

**State Management:**
```javascript
{
  currentAnalysis: Object | null,  // Current analysis results
  isServerMode: boolean            // Analysis mode toggle
}
```

**Keyboard Shortcuts:**
- `Ctrl/Cmd + Enter` — Trigger analysis
- `Escape` — Clear input (when focused)

## Data Flow

### Email Header Parsing

```
Raw Headers Text
       │
       ▼
┌──────────────────┐
│ Line-by-line     │
│ Split            │
└────────┬─────────┘
         │
         ▼
┌──────────────────┐
│ Folded Header    │◀──── Handle continuation
│ Detection        │      lines
└────────┬─────────┘
         │
         ▼
┌──────────────────┐
│ Key: Value       │
│ Extraction       │
└────────┬─────────┘
         │
         ▼
┌──────────────────┐
│ Header Object    │
│ {from: ...,      │
│  to: ...,         │
│  received: [...]} │
└──────────────────┘
```

### Authentication Results Extraction

```
Authentication-Results Header
           │
           ▼
┌──────────────────┐
│ Split by ;        │
└────────┬─────────┘
         │
         ▼
┌──────────────────┐
│ Parse key=value   │
│ pairs             │
└────────┬─────────┘
         │
         ▼
┌──────────────────┐
│ Map to SPF/DKIM/ │
│ DMARC results    │
└──────────────────┘
```

## Security Considerations

### Privacy

- **Client-side mode**: No network requests, all processing in browser
- **Server-side mode**: Only headers are sent, no email content

### Input Validation

- All user input is escaped before DOM insertion
- No `eval()` or `innerHTML` with user content
- Content-Security-Policy headers configured

### XSS Prevention

```javascript
// All text content uses textContent, not innerHTML
// For dynamic HTML, escapeHtml() helper is used
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}
```

## Browser Support

| Browser | Version | Support |
|---------|---------|---------|
| Chrome | 80+ | ✅ Full |
| Firefox | 75+ | ✅ Full |
| Safari | 13+ | ✅ Full |
| Edge | 80+ | ✅ Full |
| Mobile Safari | 13+ | ✅ Full |
| Chrome Mobile | 80+ | ✅ Full |

## Performance

### Benchmarks

| Operation | Time (avg) |
|-----------|------------|
| Parse 50 headers | ~2ms |
| Render results | ~15ms |
| Total analysis | ~50ms |

### Bundle Size

| File | Size (minified) |
|------|----------------|
| client-analyzer.js | ~8KB |
| server-analyzer.js | ~5KB |
| app.js | ~15KB |
| style.css | ~20KB |
| **Total** | ~48KB |

## Configuration

### Theme

Stored in `localStorage` as `hmadecoder-theme`:
- `"dark"` (default)
- `"light"`

### Analysis Mode

Stored in component state:
- `false` = Client-side (default)
- `true` = Server-side

## Deployment

### Vercel Configuration

```json
{
  "version": 2,
  "builds": [{ "src": "**/*", "use": "@vercel/static" }],
  "routes": [
    { "src": "/api/analyze", "dest": "/api/analyze" },
    { "src": "/(.*)", "dest": "/$1" }
  ]
}
```

### Environment Variables

For production server-side analysis:
- `OPENCLAW_API_KEY` — API authentication
- `OPENCLAW_API_URL` — MCP endpoint URL

### CORS Configuration

Server endpoints include appropriate CORS headers for cross-origin requests.

## Future Enhancements

- [ ] Add more authentication header formats
- [ ] Visual mail flow diagram (SVG)
- [ ] Export to PDF/JSON
- [ ] Batch header analysis
- [ ] Email threat intelligence integration
- [ ] Mobile app (PWA)
- [ ] Browser extension

## Testing

### Manual Testing Checklist

- [ ] Dark/light theme toggle
- [ ] Paste various email header formats
- [ ] Verify SPF/DKIM/DMARC parsing
- [ ] Check mail flow hop count
- [ ] Spam indicator thresholds
- [ ] Copy results functionality
- [ ] Keyboard shortcuts
- [ ] Mobile responsiveness
- [ ] Error handling (empty input, malformed headers)

## Dependencies

**None** — This is a pure vanilla JavaScript project with no external dependencies (except Vercel for hosting).

## Credits

- **Author**: Shlomi Goldschmiedt [@gshlomi](https://github.com/gshlomi)
- **Framework**: OpenClaw AI Assistant
- **Hosting**: Vercel

## License

MIT License

---

_Last updated: 2026-03-26_
