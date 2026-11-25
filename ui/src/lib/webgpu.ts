export interface WebGpuCapability {
  available: boolean;
  statusLabel: string;
  adapterVendor: string | null;
  recommendedEngine: "webllm_webgpu" | "ollama_local" | "offline_extractive";
}

interface NavigatorWithGpu {
  gpu?: {
    requestAdapter?: () => Promise<{
      info?: { vendor?: string; architecture?: string };
    } | null>;
  };
}

/**
 * Probes browser/WebView WebGPU support cleanly without any external requests
 * so users can pick WebLLM WebGPU inference or fall back to Ollama / Offline Extractive.
 */
export async function detectWebGpuCapability(
  nav: NavigatorWithGpu | undefined = typeof navigator !== "undefined"
    ? (navigator as unknown as NavigatorWithGpu)
    : undefined
): Promise<WebGpuCapability> {
  if (!nav || !nav.gpu || typeof nav.gpu.requestAdapter !== "function") {
    return {
      available: false,
      statusLabel: "WebGPU unavailable — using Ollama / Offline Extractive",
      adapterVendor: null,
      recommendedEngine: "ollama_local"
    };
  }

  try {
    const adapter = await nav.gpu.requestAdapter();
    if (!adapter) {
      return {
        available: false,
        statusLabel: "No WebGPU adapter detected — using Ollama / Offline Extractive",
        adapterVendor: null,
        recommendedEngine: "ollama_local"
      };
    }

    const vendor = adapter.info?.vendor ?? "Local GPU Adapter";
    return {
      available: true,
      statusLabel: `WebGPU ready (${vendor})`,
      adapterVendor: vendor,
      recommendedEngine: "webllm_webgpu"
    };
  } catch {
    return {
      available: false,
      statusLabel: "WebGPU probe restricted — using Ollama / Offline Extractive",
      adapterVendor: null,
      recommendedEngine: "offline_extractive"
    };
  }
}
