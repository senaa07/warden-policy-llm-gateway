import { Component, type ReactNode } from "react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

// Catches render errors and a lazy page whose chunk could not be loaded. Only a fixed text is
// shown; a reload fetches the current build.
export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <Alert variant="destructive" className="max-w-xl">
        <AlertTitle>This page could not be shown</AlertTitle>
        <AlertDescription>
          Reload to try again.
          <Button variant="outline" size="sm" className="mt-2" onClick={() => window.location.reload()}>
            Reload
          </Button>
        </AlertDescription>
      </Alert>
    );
  }
}
