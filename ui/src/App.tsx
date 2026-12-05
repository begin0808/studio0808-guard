// SPDX-License-Identifier: MPL-2.0
import { LightShell } from "./light/LightShell";
import { DropZone } from "./components/DropZone";
import { ToastStack } from "./components/common";

/**
 * Unified Simple Light interface. All protection controls, live scan telemetry,
 * quarantine vault, signature updater and advanced safety limits live in one
 * consistent, fluid bright design.
 */
export function App() {
  return (
    <>
      <LightShell />
      <DropZone />
      <ToastStack />
    </>
  );
}
