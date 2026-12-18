import { Maximize2, RotateCcw, ZoomIn, ZoomOut } from "lucide-react";

export default function GraphToolbar({
  onZoomIn,
  onZoomOut,
  onFitToScreen,
  onResetLayout,
}) {
  return (
    <div className="graph-toolbar" role="toolbar" aria-label="Graph viewport controls">
      <button
        type="button"
        className="toolbar-btn"
        onClick={onZoomIn}
        title="Zoom in"
        aria-label="Zoom in"
      >
        <ZoomIn size={16} />
      </button>
      <button
        type="button"
        className="toolbar-btn"
        onClick={onZoomOut}
        title="Zoom out"
        aria-label="Zoom out"
      >
        <ZoomOut size={16} />
      </button>
      <button
        type="button"
        className="toolbar-btn"
        onClick={onFitToScreen}
        title="Fit graph to screen"
        aria-label="Fit graph to screen"
      >
        <Maximize2 size={16} />
      </button>
      <button
        type="button"
        className="toolbar-btn"
        onClick={onResetLayout}
        title="Unpin all nodes and reset layout"
        aria-label="Unpin all nodes and reset layout"
      >
        <RotateCcw size={16} />
      </button>
    </div>
  );
}
