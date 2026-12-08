const fs = require('fs');
const path = require('path');
const JavaScriptObfuscator = require('javascript-obfuscator');

const srcHtmlPath = path.join(__dirname, 'public', 'index.html');
const distDir = path.join(__dirname, 'dist');
if (!fs.existsSync(distDir)) fs.mkdirSync(distDir, { recursive: true });

let html = fs.readFileSync(srcHtmlPath, 'utf8');

// Inject anti-Ctrl+U / anti-Right-Click guard
const antiInspect = `<script>document.addEventListener('contextmenu',e=>e.preventDefault());document.addEventListener('keydown',e=>{if((e.ctrlKey&&(e.key==='u'||e.key==='U'||e.key==='s'||e.key==='S'))||(e.ctrlKey&&e.shiftKey&&(e.key==='I'||e.key==='i'||e.key==='J'||e.key==='j'||e.key==='C'||e.key==='c'))||e.key==='F12'){e.preventDefault();return false;}});</script>`;
html = html.replace('</head>', antiInspect + '</head>');

// Extract and obfuscate inline <script> blocks (excluding external CDN scripts)
html = html.replace(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi, (match, code) => {
  if (!code.trim()) return match;
  try {
    const obf = JavaScriptObfuscator.obfuscate(code, {
      compact: true,
      controlFlowFlattening: false,
      deadCodeInjection: false,
      identifierNamesGenerator: 'hexadecimal',
      renameGlobals: false,
      selfDefending: false,
      stringArray: true,
      stringArrayEncoding: ['base64'],
      stringArrayThreshold: 0.75
    }).getObfuscatedCode();
    return `<script>${obf}</script>`;
  } catch (err) {
    return match;
  }
});

// Minify HTML whitespace & remove HTML comments
html = html
  .replace(/<!--[\s\S]*?-->/g, '')
  .replace(/\n\s+/g, ' ')
  .replace(/>\s+</g, '><');

fs.writeFileSync(path.join(distDir, 'index.html'), html, 'utf8');
console.log('Secure obfuscated build generated at dist/index.html');