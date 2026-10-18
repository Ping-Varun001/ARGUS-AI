import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Read workflows.js content
const workflowsPath = path.join(__dirname, 'workflows.js');
let workflowsCode = fs.readFileSync(workflowsPath, 'utf8');

// Strip out const WORKFLOWS = and evaluate
workflowsCode = workflowsCode.replace('const WORKFLOWS =', 'globalThis.WORKFLOWS =');
eval(workflowsCode);

const NODE_WIDTH = 240;
const NODE_HEIGHT = 86;

const outputDir = path.join(__dirname, '..', 'exports');

for (const [wfId, wf] of Object.entries(globalThis.WORKFLOWS)) {
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  wf.nodes.forEach(n => {
    minX = Math.min(minX, n.x);
    minY = Math.min(minY, n.y);
    maxX = Math.max(maxX, n.x + NODE_WIDTH);
    maxY = Math.max(maxY, n.y + NODE_HEIGHT);
  });

  const padding = 50;
  const width = maxX - minX + padding * 2;
  const height = maxY - minY + padding * 2;

  // Generate wires
  const wiresSvg = wf.edges.map(edge => {
    const s = wf.nodes.find(n => n.id === edge.from);
    const t = wf.nodes.find(n => n.id === edge.to);
    if (!s || !t) return '';

    let startX = s.x + NODE_WIDTH - minX + padding;
    let startY = s.y + NODE_HEIGHT / 2 - minY + padding;

    if (s.id === 'dec-output') {
      if (edge.to === 'dec-branch-allow') startY = s.y + NODE_HEIGHT * 0.25 - minY + padding;
      else if (edge.to === 'dec-branch-warn') startY = s.y + NODE_HEIGHT * 0.42 - minY + padding;
      else if (edge.to === 'dec-branch-block') startY = s.y + NODE_HEIGHT * 0.58 - minY + padding;
      else if (edge.to === 'dec-branch-escalate') startY = s.y + NODE_HEIGHT * 0.75 - minY + padding;
    }

    const endX = t.x - minX + padding;
    const endY = t.y + NODE_HEIGHT / 2 - minY + padding;
    const dx = Math.max(Math.abs(endX - startX) * 0.5, 40);

    const d = `M ${startX} ${startY} C ${startX + dx} ${startY}, ${endX - dx} ${endY}, ${endX} ${endY}`;
    let labelSvg = '';
    if (edge.label) {
      const midX = (startX + endX) / 2;
      const midY = (startY + endY) / 2;
      const tw = Math.max(edge.label.length * 6.5 + 14, 50);
      labelSvg = `
        <rect x="${midX - tw/2}" y="${midY - 10}" width="${tw}" height="20" rx="4" fill="#ffffff" stroke="#cbd5e1" />
        <text x="${midX}" y="${midY + 3}" text-anchor="middle" font-family="sans-serif" font-size="10" fill="#475569">${edge.label}</text>
      `;
    }

    return `
      <path d="${d}" fill="none" stroke="#94a3b8" stroke-width="2" marker-end="url(#arrow)" />
      ${labelSvg}
    `;
  }).join('\n');

  // Generate nodes
  const nodesSvg = wf.nodes.map(n => {
    const x = n.x - minX + padding;
    const y = n.y - minY + padding;
    const isDecision = n.isDecisionAuthority;
    const borderColor = isDecision ? '#059669' : '#e2e8f0';
    const borderWidth = isDecision ? 2 : 1;

    return `
      <g transform="translate(${x}, ${y})">
        <!-- Node Box -->
        <rect width="${NODE_WIDTH}" height="${NODE_HEIGHT}" rx="8" fill="#ffffff" stroke="${borderColor}" stroke-width="${borderWidth}" filter="url(#shadow)" />
        <rect width="${NODE_WIDTH}" height="32" rx="8" fill="#f8fafc" />
        <line x1="0" y1="32" x2="${NODE_WIDTH}" y2="32" stroke="#f1f5f9" />
        
        <!-- Category Icon Box -->
        <rect x="8" y="6" width="20" height="20" rx="4" fill="#0284c7" />
        
        <!-- Labels -->
        <text x="36" y="20" font-family="sans-serif" font-size="12" font-weight="bold" fill="#0f172a">${n.label}</text>
        <text x="12" y="52" font-family="sans-serif" font-size="10" fill="#64748b">${n.sublabel}</text>
        
        <!-- Badge -->
        <rect x="12" y="62" width="120" height="16" rx="4" fill="#f1f5f9" />
        <text x="18" y="74" font-family="monospace" font-size="9" font-weight="bold" fill="#475569">${n.badge}</text>
        
        <!-- Ports -->
        <circle cx="0" cy="${NODE_HEIGHT/2}" r="4" fill="#ffffff" stroke="#64748b" stroke-width="2" />
        <circle cx="${NODE_WIDTH}" cy="${NODE_HEIGHT/2}" r="4" fill="#ffffff" stroke="#64748b" stroke-width="2" />
      </g>
    `;
  }).join('\n');

  const svgContent = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}">
  <defs>
    <filter id="shadow" x="-5%" y="-5%" width="115%" height="115%">
      <feDropShadow dx="0" dy="2" stdDeviation="3" flood-opacity="0.08" />
    </filter>
    <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8" />
    </marker>
  </defs>
  <!-- Background -->
  <rect width="${width}" height="${height}" fill="#f8fafc" />
  
  <!-- Header Title -->
  <text x="${padding}" y="32" font-family="sans-serif" font-size="16" font-weight="bold" fill="#0f172a">ARGUS AI — ${wf.name}</text>
  <text x="${padding}" y="48" font-family="sans-serif" font-size="11" fill="#64748b">${wf.subtitle}</text>
  
  <!-- Wires -->
  ${wiresSvg}
  
  <!-- Nodes -->
  ${nodesSvg}
</svg>`;

  fs.writeFileSync(path.join(outputDir, `${wfId}.svg`), svgContent);
}

console.log('Successfully generated 8 standalone SVG workflows in exports/');
