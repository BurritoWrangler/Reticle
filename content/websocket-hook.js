/**
 * Reticle - WebSocket Hook (Content Script)
 * Monkey-patches the WebSocket constructor to intercept connections and frames.
 * Injected into pages to capture WS traffic for the inspector.
 */

(() => {
  if (window.__reticle_ws_hooked) return;
  window.__reticle_ws_hooked = true;

  const OriginalWebSocket = window.WebSocket;

  class HookedWebSocket extends OriginalWebSocket {
    constructor(url, protocols) {
      super(url, protocols);

      this.__psId = null;

      // Register connection
      browser.runtime.sendMessage({
        type: "ws-register-connection",
        data: {
          url: url,
          protocols: protocols ? (Array.isArray(protocols) ? protocols : [protocols]) : [],
          tabId: 0,
        },
      }).then((resp) => {
        this.__psId = resp?.connectionId;
      }).catch(() => {});

      // Hook open
      this.addEventListener("open", () => {
        if (this.__psId) {
          browser.runtime.sendMessage({
            type: "ws-update-connection",
            connectionId: this.__psId,
            update: { status: "open" },
          }).catch(() => {});
        }
      });

      // Hook message (received frames)
      this.addEventListener("message", (event) => {
        if (this.__psId) {
          let data = "";
          let dataType = "text";

          if (typeof event.data === "string") {
            data = event.data;
          } else if (event.data instanceof Blob) {
            data = "[Blob: " + event.data.size + " bytes]";
            dataType = "binary";
          } else if (event.data instanceof ArrayBuffer) {
            data = "[ArrayBuffer: " + event.data.byteLength + " bytes]";
            dataType = "binary";
          }

          browser.runtime.sendMessage({
            type: "ws-log-frame",
            data: {
              connectionId: this.__psId,
              direction: "received",
              data: data.substring(0, 10000), // Limit frame size
              dataType,
            },
          }).catch(() => {});
        }
      });

      // Hook close
      this.addEventListener("close", (event) => {
        if (this.__psId) {
          browser.runtime.sendMessage({
            type: "ws-update-connection",
            connectionId: this.__psId,
            update: {
              status: "closed",
              closedAt: Date.now(),
              closeCode: event.code,
              closeReason: event.reason,
            },
          }).catch(() => {});
        }
      });

      // Hook error
      this.addEventListener("error", () => {
        if (this.__psId) {
          browser.runtime.sendMessage({
            type: "ws-update-connection",
            connectionId: this.__psId,
            update: { status: "error" },
          }).catch(() => {});
        }
      });

      // Override send to capture outgoing frames
      const originalSend = this.send.bind(this);
      this.send = (data) => {
        if (this.__psId) {
          let frameData = "";
          let dataType = "text";

          if (typeof data === "string") {
            frameData = data;
          } else if (data instanceof Blob) {
            frameData = "[Blob: " + data.size + " bytes]";
            dataType = "binary";
          } else if (data instanceof ArrayBuffer) {
            frameData = "[ArrayBuffer: " + data.byteLength + " bytes]";
            dataType = "binary";
          }

          browser.runtime.sendMessage({
            type: "ws-log-frame",
            data: {
              connectionId: this.__psId,
              direction: "sent",
              data: frameData.substring(0, 10000),
              dataType,
            },
          }).catch(() => {});
        }

        return originalSend(data);
      };
    }
  }

  // Replace the global WebSocket constructor
  window.WebSocket = HookedWebSocket;
  window.WebSocket.prototype = OriginalWebSocket.prototype;
  window.WebSocket.CONNECTING = OriginalWebSocket.CONNECTING;
  window.WebSocket.OPEN = OriginalWebSocket.OPEN;
  window.WebSocket.CLOSING = OriginalWebSocket.CLOSING;
  window.WebSocket.CLOSED = OriginalWebSocket.CLOSED;
})();
