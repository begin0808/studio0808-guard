// SPDX-License-Identifier: MPL-2.0
import { useGuard } from "./state/GuardContext";
import { LightShell } from "./light/LightShell";
import { DarkShell } from "./dark/DarkShell";
import { DropZone } from "./components/DropZone";
import { ToastStack } from "./components/common";

/**
 * Persona switcher. Both shells read the same GuardProvider store, so toggling
 * swaps the whole layout while scans, threats and connection state continue.
 */
export function App() {
  const { persona } = useGuard();
  return (
    <>
      {persona === "dark" ? <DarkShell /> : <LightShell />}
      <DropZone />
      <ToastStack />
    </>
  );
}
