/**
 * ARGUS AI — Workflow Visualization Controller
 * Handles SVG canvas rendering, smooth Bezier curves, pan/zoom, node selection, and exports.
 */

(function () {
  // Application State
  const state = {
    currentWorkflowId: "system-overview",
    selectedNodeId: null,
    zoom: 1.0,
    pan: { x: 40, y: 40 },
    isPanning: false,
    panStart: { x: 0, y: 0 }
  };

  // DOM Elements
  const elements = {
    canvasWrapper: document.getElementById("canvas-wrapper"),
    canvasViewport: document.getElementById("canvas-viewport"),
    connectionsSvg: document.getElementById("connections-svg"),
    nodesLayer: document.getElementById("nodes-layer"),
    watermarkTitle: document.getElementById("watermark-title"),
    watermarkSub: document.getElementById("watermark-sub"),
    zoomIndicator: document.getElementById("zoom-indicator"),
    propertiesPanel: document.getElementById("properties-content"),
    workflowNavList: document.getElementById("workflow-nav-list"),
    btnFit: document.getElementById("btn-fit"),
    btnZoomIn: document.getElementById("btn-zoom-in"),
    btnZoomOut: document.getElementById("btn-zoom-out"),
    btnReset: document.getElementById("btn-reset"),
    btnExportSvg: document.getElementById("btn-export-svg"),
    btnExportPng: document.getElementById("btn-export-png")
  };

  // Node dimension constants (match CSS)
  const NODE_WIDTH = 240;
  const NODE_HEIGHT = 86;

  // Initialize
  function init() {
    setupSidebarNav();
    setupCanvasEvents();
    setupToolbar();
    loadWorkflow(state.currentWorkflowId);
  }

  // Setup Sidebar Navigation
  function setupSidebarNav() {
    const navItems = elements.workflowNavList.querySelectorAll(".workflow-nav-item");
    navItems.forEach((item) => {
      item.addEventListener("click", () => {
        const workflowId = item.getAttribute("data-workflow-id");
        if (workflowId && WORKFLOWS[workflowId]) {
          navItems.forEach((n) => n.classList.remove("active"));
          item.classList.add("active");
          loadWorkflow(workflowId);
        }
      });
    });
  }

  // Load a Workflow
  function loadWorkflow(workflowId) {
    const workflow = WORKFLOWS[workflowId];
    if (!workflow) return;

    state.currentWorkflowId = workflowId;
    state.selectedNodeId = null;

    // Update watermark
    elements.watermarkTitle.textContent = workflow.name;
    elements.watermarkSub.textContent = workflow.subtitle;

    // Render nodes & wires
    renderWorkflow(workflow);

    // Auto-fit to screen on workflow switch
    setTimeout(() => {
      fitToScreen();
    }, 50);

    // Select the first node by default for immediate context
    if (workflow.nodes.length > 0) {
      selectNode(workflow.nodes[0].id);
    }
  }

  // Render Nodes & Edges
  function renderWorkflow(workflow) {
    // Clear existing
    elements.nodesLayer.innerHTML = "";
    elements.connectionsSvg.innerHTML = "";

    // Add SVG defs for arrowheads
    const defs = document.createElementNS("http://www.w3.org/2000/svg", "defs");
    defs.innerHTML = `
      <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#525252" />
      </marker>
      <marker id="arrow-selected" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#ececec" />
      </marker>
    `;
    elements.connectionsSvg.appendChild(defs);

    // Create node DOM elements
    workflow.nodes.forEach((node) => {
      const nodeEl = createNodeElement(node);
      elements.nodesLayer.appendChild(nodeEl);
    });

    // Render wires (edges)
    workflow.edges.forEach((edge) => {
      renderEdge(edge, workflow);
    });

    updateViewportTransform();
  }

  // Create an n8n Node Element
  function createNodeElement(node) {
    const el = document.createElement("div");
    el.className = `n8n-node ${node.isDecisionAuthority ? "is-decision" : ""}`;
    el.id = `node-${node.id}`;
    el.style.left = `${node.x}px`;
    el.style.top = `${node.y}px`;

    const categoryClass = `category-${(node.category || "evidence").toLowerCase()}`;

    // Port definitions
    let portsHtml = "";
    if (node.category !== "Ingress") {
      portsHtml += `<div class="port port-input" data-port="input"></div>`;
    }
    if (node.id === "dec-output") {
      portsHtml += `
        <div class="port port-output port-branch-allow" data-port="allow" title="ALLOW Branch"></div>
        <div class="port port-output port-branch-warn" data-port="warn" title="WARN Branch"></div>
        <div class="port port-output port-branch-block" data-port="block" title="BLOCK Branch"></div>
        <div class="port port-output port-branch-escalate" data-port="escalate" title="ESCALATE Branch"></div>
      `;
    } else if (node.category !== "Action" && !node.id.endsWith("-output")) {
      portsHtml += `<div class="port port-output" data-port="output"></div>`;
    }

    el.innerHTML = `
      ${portsHtml}
      <div class="n8n-node-header">
        <div class="node-icon-box ${categoryClass}">
          ${getIconSvg(node.icon)}
        </div>
        <div class="node-title-group">
          <div class="node-title" title="${escapeHtml(node.label)}">${escapeHtml(node.label)}</div>
          <div class="node-sublabel" title="${escapeHtml(node.sublabel)}">${escapeHtml(node.sublabel)}</div>
        </div>
      </div>
      <div class="n8n-node-body">
        <span class="node-badge">${escapeHtml(node.badge)}</span>
        <span class="node-inspect-hint">Inspect &rarr;</span>
      </div>
    `;

    // Click to select
    el.addEventListener("click", (e) => {
      e.stopPropagation();
      selectNode(node.id);
    });

    return el;
  }

  // Render Bezier Curve Edge
  function renderEdge(edge, workflow) {
    const sourceNode = workflow.nodes.find((n) => n.id === edge.from);
    const targetNode = workflow.nodes.find((n) => n.id === edge.to);

    if (!sourceNode || !targetNode) return;

    // Calculate port coordinates
    let startX = sourceNode.x + NODE_WIDTH;
    let startY = sourceNode.y + NODE_HEIGHT / 2;

    // Multi-branch port offset for decision router node
    if (sourceNode.id === "dec-output") {
      if (edge.to === "dec-branch-allow") startY = sourceNode.y + NODE_HEIGHT * 0.25;
      else if (edge.to === "dec-branch-warn") startY = sourceNode.y + NODE_HEIGHT * 0.42;
      else if (edge.to === "dec-branch-block") startY = sourceNode.y + NODE_HEIGHT * 0.58;
      else if (edge.to === "dec-branch-escalate") startY = sourceNode.y + NODE_HEIGHT * 0.75;
    }

    const endX = targetNode.x;
    const endY = targetNode.y + NODE_HEIGHT / 2;

    // Cubic Bezier curvature
    const dx = Math.max(Math.abs(endX - startX) * 0.5, 40);
    const pathD = `M ${startX} ${startY} C ${startX + dx} ${startY}, ${endX - dx} ${endY}, ${endX} ${endY}`;

    const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
    g.id = `edge-${edge.from}-${edge.to}`;
    g.setAttribute("data-from", edge.from);
    g.setAttribute("data-to", edge.to);

    // Path element
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", pathD);
    path.setAttribute("class", `wire-path ${edge.style === "dashed" ? "wire-dashed" : ""}`);
    path.setAttribute("marker-end", "url(#arrow)");
    g.appendChild(path);

    // Edge label pill if provided
    if (edge.label) {
      const midX = (startX + endX) / 2;
      const midY = (startY + endY) / 2;
      const labelText = edge.label;
      const textWidth = Math.max(labelText.length * 6.5 + 14, 50);

      const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
      rect.setAttribute("x", midX - textWidth / 2);
      rect.setAttribute("y", midY - 10);
      rect.setAttribute("width", textWidth);
      rect.setAttribute("height", 20);
      rect.setAttribute("class", "wire-label-rect");
      g.appendChild(rect);

      const text = document.createElementNS("http://www.w3.org/2000/svg", "text");
      text.setAttribute("x", midX);
      text.setAttribute("y", midY);
      text.setAttribute("class", "wire-label-text");
      text.textContent = labelText;
      g.appendChild(text);
    }

    elements.connectionsSvg.appendChild(g);
  }

  // Select a Node & Show in Properties Panel
  function selectNode(nodeId) {
    state.selectedNodeId = nodeId;

    // Update node DOM classes
    document.querySelectorAll(".n8n-node").forEach((n) => {
      n.classList.toggle("selected", n.id === `node-${nodeId}`);
    });

    // Highlight incident edges
    document.querySelectorAll(".wire-path").forEach((p) => {
      p.classList.remove("wire-highlighted");
      p.setAttribute("marker-end", "url(#arrow)");
    });

    document.querySelectorAll(`g[data-from="${nodeId}"], g[data-to="${nodeId}"]`).forEach((g) => {
      const p = g.querySelector(".wire-path");
      if (p) {
        p.classList.add("wire-highlighted");
        p.setAttribute("marker-end", "url(#arrow-selected)");
      }
    });

    // Populate properties panel
    const workflow = WORKFLOWS[state.currentWorkflowId];
    if (!workflow) return;

    const node = workflow.nodes.find((n) => n.id === nodeId);
    if (!node) return;

    const details = NODE_DETAILS[node.detailsKey] || {
      title: node.label,
      component: node.sublabel,
      type: node.category,
      purpose: "Processes inputs according to configured architecture rules.",
      inputs: ["Context parameters"],
      logic: "Executes deterministic pipeline steps.",
      outputs: ["Schema-validated findings"],
      invariants: ["Adheres to ARGUS AI security invariants."],
      sampleData: { "status": "processed" }
    };

    renderPropertiesPanel(node, details);
  }

  // Render Right-Side Properties Panel
  function renderPropertiesPanel(node, details) {
    const isDecision = node.isDecisionAuthority || details.component?.includes("decision_engine");

    elements.propertiesPanel.innerHTML = `
      <div class="properties-header">
        <div class="prop-title-group">
          <h3>${escapeHtml(details.title)}</h3>
          <div class="prop-component-tag">${escapeHtml(details.component || node.sublabel)}</div>
        </div>
      </div>

      <div class="properties-content">
        ${isDecision ? `
          <div class="authority-callout">
            <h4>★ Exclusive Policy Decision Authority</h4>
            <p>The Deterministic Decision Engine is <strong>NOT an AI agent</strong>. It evaluates the 7-row Decision Precedence Table. Mandatory policies cannot be overridden by risk scores, agent opinions, or LLM text.</p>
          </div>
        ` : ""}

        <div class="prop-section">
          <div class="prop-section-title">Purpose & Context</div>
          <div class="prop-card">${escapeHtml(details.purpose)}</div>
        </div>

        <div class="prop-section">
          <div class="prop-section-title">Inputs Consumed</div>
          <ul class="prop-list">
            ${(details.inputs || []).map((inp) => `
              <li><span class="prop-bullet">&bull;</span><span>${escapeHtml(inp)}</span></li>
            `).join("")}
          </ul>
        </div>

        <div class="prop-section">
          <div class="prop-section-title">Processing & Algorithmic Logic</div>
          <div class="prop-card">${escapeHtml(details.logic)}</div>
        </div>

        <div class="prop-section">
          <div class="prop-section-title">Outputs Produced</div>
          <ul class="prop-list">
            ${(details.outputs || []).map((out) => `
              <li><span class="prop-bullet">&bull;</span><span>${escapeHtml(out)}</span></li>
            `).join("")}
          </ul>
        </div>

        <div class="prop-section">
          <div class="prop-section-title">Security Invariants & Guarantees</div>
          <div class="invariants-box">
            <ul class="prop-list">
              ${(details.invariants || []).map((inv) => `
                <li><span class="prop-bullet">&bull;</span><span>${escapeHtml(inv)}</span></li>
              `).join("")}
            </ul>
          </div>
        </div>

        ${details.sampleData ? `
          <div class="prop-section">
            <div class="json-viewer">
              <div class="json-header">
                <span>Illustrative Schema Payload</span>
                <button class="copy-btn" id="btn-copy-json">Copy JSON</button>
              </div>
              <pre class="json-pre">${escapeHtml(JSON.stringify(details.sampleData, null, 2))}</pre>
            </div>
          </div>
        ` : ""}
      </div>
    `;

    // Attach copy JSON button
    const copyBtn = document.getElementById("btn-copy-json");
    if (copyBtn && details.sampleData) {
      copyBtn.addEventListener("click", () => {
        navigator.clipboard.writeText(JSON.stringify(details.sampleData, null, 2));
        copyBtn.textContent = "Copied!";
        setTimeout(() => (copyBtn.textContent = "Copy JSON"), 2000);
      });
    }
  }

  // Setup Canvas Drag Panning & Wheel Zoom
  function setupCanvasEvents() {
    // Pan start
    elements.canvasWrapper.addEventListener("mousedown", (e) => {
      // Only pan if clicking canvas background (not node)
      if (e.target.closest(".n8n-node")) return;

      state.isPanning = true;
      state.panStart = { x: e.clientX - state.pan.x, y: e.clientY - state.pan.y };
      elements.canvasWrapper.classList.add("panning");
    });

    // Pan move
    window.addEventListener("mousemove", (e) => {
      if (!state.isPanning) return;
      state.pan.x = e.clientX - state.panStart.x;
      state.pan.y = e.clientY - state.panStart.y;
      updateViewportTransform();
    });

    // Pan end
    window.addEventListener("mouseup", () => {
      state.isPanning = false;
      elements.canvasWrapper.classList.remove("panning");
    });

    // Zoom on mouse wheel
    elements.canvasWrapper.addEventListener("wheel", (e) => {
      e.preventDefault();
      const rect = elements.canvasWrapper.getBoundingClientRect();
      const mouseX = e.clientX - rect.left;
      const mouseY = e.clientY - rect.top;

      const zoomFactor = e.deltaY < 0 ? 1.1 : 0.9;
      const newZoom = Math.max(0.3, Math.min(2.5, state.zoom * zoomFactor));

      // Zoom toward cursor
      state.pan.x = mouseX - (mouseX - state.pan.x) * (newZoom / state.zoom);
      state.pan.y = mouseY - (mouseY - state.pan.y) * (newZoom / state.zoom);
      state.zoom = newZoom;

      updateViewportTransform();
    }, { passive: false });
  }

  // Setup Toolbar Actions
  function setupToolbar() {
    elements.btnFit.addEventListener("click", fitToScreen);

    elements.btnZoomIn.addEventListener("click", () => {
      setZoom(state.zoom * 1.2);
    });

    elements.btnZoomOut.addEventListener("click", () => {
      setZoom(state.zoom / 1.2);
    });

    elements.btnReset.addEventListener("click", () => {
      state.zoom = 1.0;
      state.pan = { x: 50, y: 50 };
      updateViewportTransform();
    });

    elements.btnExportSvg.addEventListener("click", exportSvg);
    elements.btnExportPng.addEventListener("click", exportPng);
  }

  function setZoom(newZoom) {
    const rect = elements.canvasWrapper.getBoundingClientRect();
    const centerX = rect.width / 2;
    const centerY = rect.height / 2;

    const clampedZoom = Math.max(0.3, Math.min(2.5, newZoom));
    state.pan.x = centerX - (centerX - state.pan.x) * (clampedZoom / state.zoom);
    state.pan.y = centerY - (centerY - state.pan.y) * (clampedZoom / state.zoom);
    state.zoom = clampedZoom;

    updateViewportTransform();
  }

  // Fit Nodes into Screen Viewport
  function fitToScreen() {
    const workflow = WORKFLOWS[state.currentWorkflowId];
    if (!workflow || workflow.nodes.length === 0) return;

    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;

    workflow.nodes.forEach((n) => {
      minX = Math.min(minX, n.x);
      minY = Math.min(minY, n.y);
      maxX = Math.max(maxX, n.x + NODE_WIDTH);
      maxY = Math.max(maxY, n.y + NODE_HEIGHT);
    });

    const rect = elements.canvasWrapper.getBoundingClientRect();
    const padding = 70;

    const graphWidth = maxX - minX;
    const graphHeight = maxY - minY;

    const scaleX = (rect.width - padding * 2) / graphWidth;
    const scaleY = (rect.height - padding * 2) / graphHeight;

    const optimalZoom = Math.max(0.4, Math.min(1.2, Math.min(scaleX, scaleY)));

    state.zoom = optimalZoom;
    state.pan.x = (rect.width - graphWidth * optimalZoom) / 2 - minX * optimalZoom;
    state.pan.y = (rect.height - graphHeight * optimalZoom) / 2 - minY * optimalZoom;

    updateViewportTransform();
  }

  // Update Canvas Transform & Indicator
  function updateViewportTransform() {
    elements.canvasViewport.style.transform = `translate(${state.pan.x}px, ${state.pan.y}px) scale(${state.zoom})`;
    elements.zoomIndicator.textContent = `${Math.round(state.zoom * 100)}%`;
  }

  // Export Workflow as Standalone SVG
  function exportSvg() {
    const workflow = WORKFLOWS[state.currentWorkflowId];
    if (!workflow) return;

    // Calculate bounds
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    workflow.nodes.forEach((n) => {
      minX = Math.min(minX, n.x);
      minY = Math.min(minY, n.y);
      maxX = Math.max(maxX, n.x + NODE_WIDTH);
      maxY = Math.max(maxY, n.y + NODE_HEIGHT);
    });

    const padding = 40;
    const width = maxX - minX + padding * 2;
    const height = maxY - minY + padding * 2;

    const svgContent = `
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}">
        <style>
          .bg { fill: #0d0d0d; }
          .node { fill: #171717; stroke: rgba(255,255,255,0.14); rx: 8px; }
          .node-title { font-family: sans-serif; font-size: 13px; font-weight: bold; fill: #ececec; }
          .node-sub { font-family: sans-serif; font-size: 10px; fill: #9b9b9b; }
          .badge { font-family: monospace; font-size: 9px; font-weight: bold; fill: #9b9b9b; }
          .wire-path { fill: none; stroke: #404040; stroke-width: 2px; }
          .wire-label-rect { fill: #171717; stroke: rgba(255,255,255,0.14); rx: 4px; }
          .wire-label-text { font-family: sans-serif; font-size: 9px; fill: #b4b4b4; text-anchor: middle; dominant-baseline: central; }
        </style>
        <rect width="${width}" height="${height}" class="bg" />
        <g transform="translate(${-minX + padding}, ${-minY + padding})">
          ${elements.connectionsSvg.innerHTML}
          ${workflow.nodes.map((n) => `
            <g transform="translate(${n.x}, ${n.y})">
              <rect width="${NODE_WIDTH}" height="${NODE_HEIGHT}" class="node" />
              <text x="44" y="30" class="node-title">${escapeHtml(n.label)}</text>
              <text x="44" y="46" class="node-sub">${escapeHtml(n.sublabel)}</text>
              <rect x="12" y="58" width="100" height="18" rx="4" fill="#212121" />
              <text x="18" y="70" class="badge">${escapeHtml(n.badge)}</text>
            </g>
          `).join("")}
        </g>
      </svg>
    `;

    const blob = new Blob([svgContent], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `argus_ai_${workflow.id}.svg`;
    link.click();
    URL.revokeObjectURL(url);
  }

  // Export Workflow as PNG
  function exportPng() {
    const workflow = WORKFLOWS[state.currentWorkflowId];
    if (!workflow) return;

    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    workflow.nodes.forEach((n) => {
      minX = Math.min(minX, n.x);
      minY = Math.min(minY, n.y);
      maxX = Math.max(maxX, n.x + NODE_WIDTH);
      maxY = Math.max(maxY, n.y + NODE_HEIGHT);
    });

    const padding = 50;
    const width = (maxX - minX + padding * 2);
    const height = (maxY - minY + padding * 2);

    const canvas = document.createElement("canvas");
    canvas.width = width * 2; // high-dpi
    canvas.height = height * 2;
    const ctx = canvas.getContext("2d");
    ctx.scale(2, 2);

    // Draw background
    ctx.fillStyle = "#0d0d0d";
    ctx.fillRect(0, 0, width, height);

    // Draw title
    ctx.font = "bold 16px sans-serif";
    ctx.fillStyle = "#ececec";
    ctx.fillText(`ARGUS AI — ${workflow.name}`, padding, 32);

    // Render node boxes
    workflow.nodes.forEach((n) => {
      const x = n.x - minX + padding;
      const y = n.y - minY + padding;

      // Card shadow & box
      ctx.fillStyle = "#171717";
      ctx.strokeStyle = "#2f2f2f";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect(x, y, NODE_WIDTH, NODE_HEIGHT, 8);
      ctx.fill();
      ctx.stroke();

      // Title
      ctx.font = "bold 12px sans-serif";
      ctx.fillStyle = "#ececec";
      ctx.fillText(n.label, x + 14, y + 28);

      // Subtitle
      ctx.font = "10px sans-serif";
      ctx.fillStyle = "#9b9b9b";
      ctx.fillText(n.sublabel, x + 14, y + 46);

      // Badge
      ctx.fillStyle = "#212121";
      ctx.beginPath();
      ctx.roundRect(x + 14, y + 56, 120, 18, 4);
      ctx.fill();

      ctx.font = "bold 9px monospace";
      ctx.fillStyle = "#9b9b9b";
      ctx.fillText(n.badge, x + 20, y + 69);
    });

    const link = document.createElement("a");
    link.download = `argus_ai_${workflow.id}.png`;
    link.href = canvas.toDataURL("image/png");
    link.click();
  }

  // Helper: Inline SVG Icons
  function getIconSvg(iconName) {
    switch (iconName) {
      case "globe":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/></svg>`;
      case "globe-2":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>`;
      case "file-search":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><circle cx="11.5" cy="14.5" r="2.5"/><path d="m13.5 16.5 2 2"/></svg>`;
      case "activity":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`;
      case "file-check":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><polyline points="9 15 11 17 15 13"/></svg>`;
      case "gauge":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/></svg>`;
      case "lock":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;
      case "file-code":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><polyline points="10 13 8 15 10 17"/><polyline points="14 13 16 15 14 17"/></svg>`;
      case "server":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="8" rx="2" ry="2"/><rect x="2" y="14" width="20" height="8" rx="2" ry="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>`;
      case "git-branch":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="3" x2="6" y2="15"/><circle cx="18" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M18 9a9 9 0 0 1-9 9"/></svg>`;
      case "alert-triangle":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`;
      case "check-circle":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>`;
      case "shield":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`;
      case "shield-alert":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`;
      case "cpu":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/></svg>`;
      case "database":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>`;
      case "clock":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>`;
      case "layers":
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>`;
      default:
        return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8"/></svg>`;
    }
  }

  // Helper: HTML Escaping
  function escapeHtml(str) {
    if (typeof str !== "string") return str ?? "";
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  // Start on DOM ready
  document.addEventListener("DOMContentLoaded", init);
})();
