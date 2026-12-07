import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./styles.css";

class DashboardBoundary extends React.Component<React.PropsWithChildren, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    if (this.state.failed) return <main className="page">
      <section className="card narrow">
        <h1>Unable to display the dashboard</h1>
        <p role="alert">Some workspace data could not be displayed.</p>
        <button onClick={() => this.setState({failed:false})}>Return to sign in</button>
      </section>
    </main>;
    return this.props.children;
  }
}
ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode><DashboardBoundary><App /></DashboardBoundary></React.StrictMode>
);
