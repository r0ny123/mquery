(function () {
  var counter = 0;
  var sources = document.querySelectorAll("pre.mermaid");
  Array.prototype.forEach.call(sources, function (node) {
    node.classList.remove("mermaid");
    node.classList.add("mermaid-source");
  });
  mermaid.initialize({ startOnLoad: false, theme: "default", securityLevel: "strict" });
  Array.prototype.forEach.call(document.querySelectorAll("pre.mermaid-source"), function (node) {
    node.classList.remove("mermaid-source");
    var text = node.textContent.trim();
    if (!text) {
      return;
    }
    mermaid.render("mmd-" + (counter += 1), text).then(function (result) {
      var target = document.createElement("div");
      target.className = "mermaid";
      target.innerHTML = result.svg;
      node.replaceWith(target);
    }).catch(function (error) {
      console.error("mermaid: " + (error && error.message ? error.message : error));
      node.classList.add("mermaid-error");
    });
  });
})();
