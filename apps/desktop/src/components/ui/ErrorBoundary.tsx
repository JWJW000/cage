import React from "react";

interface ErrorBoundaryProps {
  label?: string;
  children: React.ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, message: "" };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error?.message || "界面渲染出现异常",
    };
  }

  componentDidCatch(error: Error) {
    console.error(`[Cage ErrorBoundary${this.props.label ? `:${this.props.label}` : ""}]`, error);
  }

  handleReset = () => {
    this.setState({ hasError: false, message: "" });
  };

  render() {
    if (this.state.hasError) {
      return (
        <div className="empty-state" style={{ padding: "32px 24px" }}>
          <div className="empty-title">
            {this.props.label ? `${this.props.label}加载失败` : "页面渲染异常"}
          </div>
          <div className="empty-sub">{this.state.message}</div>
          <button
            type="button"
            className="btn primary"
            style={{ marginTop: 12 }}
            onClick={this.handleReset}
          >
            重试加载
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
