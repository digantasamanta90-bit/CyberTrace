function safeFilenamePart(value) {
  return String(value || "scan")
    .toLowerCase()
    .replace(/[^a-z0-9.-]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

function getDateStamp() {
  return new Date().toISOString().slice(0, 10);
}

function triggerBlobDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Download the complete ScanResult payload as formatted JSON.
 */
export function exportScanJSON(scanResult) {
  if (!scanResult) {
    throw new Error("No scan data available to export.");
  }
  const safeDomain = safeFilenamePart(scanResult.target_domain);
  const filename = `cybertrace-${safeDomain}-${getDateStamp()}.json`;
  const blob = new Blob([JSON.stringify(scanResult, null, 2)], {
    type: "application/json",
  });
  triggerBlobDownload(blob, filename);
}

/**
 * Clone the live D3 SVG, inline theme styling, render to HiDPI canvas, and download PNG.
 */
export async function exportGraphPNG(scanResult, svgId = "cybertrace-graph-svg") {
  if (!scanResult) {
    throw new Error("No scan data available to export.");
  }

  const svgEl = document.getElementById(svgId);
  if (!svgEl) {
    throw new Error("Graph SVG element was not found.");
  }

  const viewport = svgEl.querySelector(".graph-viewport");
  if (!viewport) {
    throw new Error("Graph viewport is empty.");
  }

  const rawBBox = viewport.getBBox();
  const hasGeometry =
    rawBBox && Number.isFinite(rawBBox.width) && rawBBox.width > 0 && rawBBox.height > 0;
  const bbox = hasGeometry
    ? rawBBox
    : {
        x: 0,
        y: 0,
        width: svgEl.clientWidth || 900,
        height: svgEl.clientHeight || 600,
      };

  const padding = 60;
  const vbX = bbox.x - padding;
  const vbY = bbox.y - padding;
  const vbW = Math.max(360, bbox.width + padding * 2);
  const vbH = Math.max(260, bbox.height + padding * 2);

  const clonedSvg = svgEl.cloneNode(true);
  clonedSvg.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  clonedSvg.setAttribute("xmlns:xlink", "http://www.w3.org/1999/xlink");
  clonedSvg.setAttribute("width", String(Math.ceil(vbW)));
  clonedSvg.setAttribute("height", String(Math.ceil(vbH)));
  clonedSvg.setAttribute("viewBox", `${vbX} ${vbY} ${vbW} ${vbH}`);

  const clonedViewport = clonedSvg.querySelector(".graph-viewport");
  if (clonedViewport) {
    clonedViewport.setAttribute("transform", "translate(0,0) scale(1)");
  }

  // Inline critical SVG typography and stroke rules so serialized SVG renders identically
  clonedSvg.querySelectorAll(".node-glyph").forEach((el) => {
    el.setAttribute("fill", "#07101D");
    el.setAttribute("font-family", "Consolas, monospace");
    el.setAttribute("font-weight", "800");
  });

  clonedSvg.querySelectorAll(".node-label").forEach((el) => {
    el.setAttribute("fill", "#F8FAFC");
    el.setAttribute("font-family", "Inter, system-ui, sans-serif");
    el.setAttribute("font-size", "11px");
    el.setAttribute("font-weight", "500");
    el.setAttribute("paint-order", "stroke");
    el.setAttribute("stroke", "#0B1120");
    el.setAttribute("stroke-width", "3px");
    el.setAttribute("stroke-linejoin", "round");
  });

  clonedSvg.querySelectorAll(".edge-label").forEach((el) => {
    if (el.getAttribute("opacity") === "0") {
      el.remove();
      return;
    }
    el.setAttribute("fill", "#38BDF8");
    el.setAttribute("font-family", "Inter, system-ui, sans-serif");
    el.setAttribute("font-size", "9px");
    el.setAttribute("paint-order", "stroke");
    el.setAttribute("stroke", "#0B1120");
    el.setAttribute("stroke-width", "3px");
  });

  clonedSvg.querySelectorAll(".risk-pulse").forEach((el) => {
    el.setAttribute("stroke-opacity", "1");
  });

  // Prepend solid dark background rect
  const bgRect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  bgRect.setAttribute("x", String(vbX));
  bgRect.setAttribute("y", String(vbY));
  bgRect.setAttribute("width", String(vbW));
  bgRect.setAttribute("height", String(vbH));
  bgRect.setAttribute("fill", "#0B1120");

  if (clonedViewport) {
    clonedSvg.insertBefore(bgRect, clonedViewport);
  } else {
    clonedSvg.prepend(bgRect);
  }

  // Append subtle footer watermark in bottom-right
  const footer = document.createElementNS("http://www.w3.org/2000/svg", "text");
  footer.setAttribute("x", String(vbX + vbW - 18));
  footer.setAttribute("y", String(vbY + vbH - 16));
  footer.setAttribute("text-anchor", "end");
  footer.setAttribute("fill", "#94A3B8");
  footer.setAttribute("font-family", "Inter, system-ui, sans-serif");
  footer.setAttribute("font-size", "12px");
  footer.textContent = `CyberTrace | ${scanResult.target_domain} | Score: ${scanResult.summary?.exposure_score ?? 0}/100`;
  clonedSvg.appendChild(footer);

  const serializer = new XMLSerializer();
  const svgMarkup = `<?xml version="1.0" encoding="UTF-8"?>\n${serializer.serializeToString(clonedSvg)}`;
  const svgBlob = new Blob([svgMarkup], { type: "image/svg+xml;charset=utf-8" });
  const svgUrl = URL.createObjectURL(svgBlob);

  try {
    const img = await new Promise((resolve, reject) => {
      const image = new Image();
      image.onload = () => resolve(image);
      image.onerror = () => reject(new Error("Failed to render SVG snapshot for PNG export."));
      image.src = svgUrl;
    });

    const scale = Math.min(2, 3200 / Math.max(vbW, vbH));
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(vbW * scale));
    canvas.height = Math.max(1, Math.round(vbH * scale));

    const ctx = canvas.getContext("2d");
    if (!ctx) {
      throw new Error("Canvas 2D context is unavailable.");
    }

    ctx.fillStyle = "#0B1120";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);

    const pngBlob = await new Promise((resolve, reject) => {
      canvas.toBlob((blob) => {
        if (blob) resolve(blob);
        else reject(new Error("Canvas failed to encode PNG blob."));
      }, "image/png");
    });

    const safeDomain = safeFilenamePart(scanResult.target_domain);
    triggerBlobDownload(pngBlob, `cybertrace-${safeDomain}-${getDateStamp()}.png`);
  } finally {
    URL.revokeObjectURL(svgUrl);
  }
}
