import { Component, type ErrorInfo, type ReactNode } from "react";
import { Button } from "./Button";

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false, message: "" };

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error?.message || "渲染异常" };
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    // Error state is rendered directly for safe recovery
  }

  render() {
    if (this.state.hasError) {
      return (
        <div
          style={{
            height: "100%",
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            justifyContent: "center",
            gap: 14,
            padding: 32,
            background: "var(--bg-canvas)",
            color: "var(--text-primary)",
          }}
        >
          <div style={{ fontSize: 16, fontWeight: 600 }}>界面发生异常</div>
          <div className="mono" style={{ fontSize: 12.5, color: "var(--text-secondary)", maxWidth: 460 }}>
            {this.state.message}
          </div>
          <Button
            variant="primary"
            onClick={() => {
              this.setState({ hasError: false, message: "" });
              window.location.reload();
            }}
          >
            重新加载
          </Button>
        </div>
      );
    }
    return this.props.children;
  }
}
