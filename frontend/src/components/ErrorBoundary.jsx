import { Component } from "react";
import { AlertOctagon, RotateCcw } from "lucide-react";

export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, errorMessage: "" };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      errorMessage:
        error instanceof Error ? error.message : "Unexpected rendering error.",
    };
  }

  componentDidCatch(error, info) {
    console.error("CyberTrace workspace error boundary caught:", error, info);
  }

  handleReset = () => {
    this.setState({ hasError: false, errorMessage: "" });
    this.props.onReset?.();
  };

  render() {
    if (this.state.hasError) {
      return (
        <div className="error-boundary-stage" role="alert">
          <div className="error-boundary-card">
            <AlertOctagon size={32} color="#EF4444" style={{ marginBottom: "0.75rem" }} />
            <h2>Graph rendering encountered an unexpected error</h2>
            <p className="error-boundary-detail mono">{this.state.errorMessage}</p>
            <button
              type="button"
              className="btn btn-primary"
              onClick={this.handleReset}
            >
              <RotateCcw size={15} />
              <span>Reset Workspace</span>
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
