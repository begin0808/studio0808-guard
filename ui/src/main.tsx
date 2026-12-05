// SPDX-License-Identifier: MPL-2.0
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { GuardProvider } from "./state/GuardContext";
import { App } from "./App";
import "./index.css";

const container = document.getElementById("root");
if (container) {
  createRoot(container).render(
    <StrictMode>
      <GuardProvider>
        <App />
      </GuardProvider>
    </StrictMode>,
  );
}
