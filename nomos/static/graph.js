// An item's neighbourhood, drawn (DESIGN 13.3). Clicking a node draws its
// neighbours too; "Open" goes to its page. Every name comes from the estate,
// so it is only ever drawn on the canvas or set as text, never as markup.
(function () {
  "use strict";
  var box = document.getElementById("graph");
  if (!box || typeof cytoscape !== "function") return;
  box.hidden = false;  // drawn into only where the script runs
  var root = box.getAttribute("data-item");
  var status = document.getElementById("graph-status");
  var open = document.getElementById("graph-open");
  var css = getComputedStyle(document.documentElement);
  function v(name) { return css.getPropertyValue(name).trim(); }
  var colour = { critical: v("--bad"), high: v("--bad"), medium: v("--warn"), low: v("--muted") };

  var cy = cytoscape({
    container: box,
    minZoom: 0.2,
    maxZoom: 1.6,
    style: [
      { selector: "node", style: {
        label: "data(label)", "font-size": 11, color: v("--fg"),
        "text-valign": "bottom", "text-margin-y": 4, "text-wrap": "ellipsis",
        "text-max-width": 160, width: 18, height: 18,
        "background-color": v("--card"), "border-width": 2, "border-color": v("--line") } },
      { selector: "node[worst]", style: { "border-color": "data(colour)", "border-width": 4 } },
      { selector: "node[?root]", style: { width: 28, height: 28, "font-weight": 600 } },
      { selector: "node[?expanded]", style: { "background-color": v("--line") } },
      { selector: "node:selected", style: { "overlay-color": v("--accent"), "overlay-opacity": 0.2 } },
      { selector: "edge", style: {
        label: "data(verb)", "font-size": 9, color: v("--muted"), width: 1.5,
        "line-color": v("--muted"), "target-arrow-color": v("--muted"),
        "target-arrow-shape": "triangle", "curve-style": "bezier",
        "text-rotation": "autorotate", "text-background-color": v("--bg"),
        "text-background-opacity": 1 } },
      { selector: "edge[known != 'current']", style: { "line-style": "dashed" } }
    ]
  });

  function say(text) { status.textContent = text; }

  function add(n) {
    var added = 0;
    n.nodes.forEach(function (x) {
      if (cy.getElementById(x.id).length) return;
      var label = (x.observed && x.observed.untrusted_label) || x.id;
      var data = { id: x.id, label: label, cls: x["class"], root: x.id === root };
      if (x.worst) { data.worst = x.worst; data.colour = colour[x.worst]; }
      data.findings = x.open_findings;
      cy.add({ group: "nodes", data: data });
      added += 1;
    });
    n.edges.forEach(function (e) {
      var id = e.from + " " + e.verb + " " + e.to;
      if (cy.getElementById(id).length) return;
      cy.add({ group: "edges", data: { id: id, source: e.from, target: e.to,
        verb: e.verb, known: e.known } });
    });
    return added;
  }

  function expand(id) {
    var node = cy.getElementById(id);
    if (node.length && node.data("expanded")) return Promise.resolve();
    say("Reading the neighbours of " + id + "…");
    return fetch("/items/" + encodeURIComponent(id) + "/neighbourhood", {
      credentials: "same-origin", headers: { Accept: "application/json" }
    }).then(function (r) {
      if (!r.ok) throw new Error(r.status === 404 ? "not found" : "status " + r.status);
      return r.json();
    }).then(function (n) {
      var added = add(n);
      cy.getElementById(id).data("expanded", true);
      cy.layout({ name: "cose", animate: false, nodeDimensionsIncludeLabels: true,
        randomize: false, padding: 20 }).run();
      var name = cy.getElementById(id).data("label") || id;
      var notes = [(id === root ? added - 1 : added) + " more drawn"];
      if (n.not_visible) notes.push(n.not_visible + " you may not see, not drawn");
      if (n.truncated) notes.push("more than are drawn");
      say(name + ": " + notes.join("; ") + ". Click a node to draw its neighbours.");
    }).catch(function (err) { say("Could not read the neighbours of " + id + ": " + err.message); });
  }

  cy.on("tap", "node", function (evt) {
    var n = evt.target;
    var findings = n.data("findings");
    open.textContent = "Open " + n.data("label") + " (" + n.data("cls") +
      (findings ? ", " + findings + " open finding" + (findings > 1 ? "s" : "") : "") + ")";
    open.setAttribute("href", "/items/" + encodeURIComponent(n.id()));
    open.hidden = false;
    expand(n.id());
  });
  cy.on("dbltap", "node", function (evt) {
    window.location.assign("/items/" + encodeURIComponent(evt.target.id()));
  });

  expand(root);
})();
