export interface AiServerEnvironmentSettings {
  provider?: string;
  model?: string;
  baseUrl?: string;
}

export interface WorkspaceAiEndpointInput {
  userProvider: string;
  userBaseUrl: string;
  workspaceProvider?: string;
  workspaceBaseUrl?: string;
  workspaceTrusted: boolean;
  confirmedHosts: ReadonlySet<string>;
}

export interface ResolvedAiEndpointSettings {
  provider: string;
  baseUrl: string;
  pendingConfirmationHost?: string;
}

export function extractEndpointHost(rawUrl?: string): string | undefined {
  const trimmed = rawUrl?.trim();
  if (!trimmed) {
    return undefined;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return undefined;
    }
    return parsed.host || undefined;
  } catch {
    return undefined;
  }
}

/**
 * Enforce untrusted-repository rules for AI settings:
 * - Workspace settings can NEVER override `provider`.
 * - Workspace `baseUrl` is ignored unless VS Code Workspace Trust is granted AND
 *   the user has explicitly confirmed the full hostname.
 */
export function resolveAiEndpointSettings(
  input: WorkspaceAiEndpointInput,
): ResolvedAiEndpointSettings {
  const provider = (input.userProvider || "ollama").toLowerCase().trim();
  const userBaseUrl = input.userBaseUrl?.trim() ?? "";
  const workspaceBaseUrl = input.workspaceBaseUrl?.trim() ?? "";

  if (!workspaceBaseUrl || workspaceBaseUrl === userBaseUrl) {
    return { provider, baseUrl: userBaseUrl };
  }

  if (!input.workspaceTrusted) {
    return { provider, baseUrl: userBaseUrl };
  }

  const host = extractEndpointHost(workspaceBaseUrl);
  if (!host) {
    return { provider, baseUrl: userBaseUrl };
  }

  if (input.confirmedHosts.has(host)) {
    return { provider, baseUrl: workspaceBaseUrl };
  }

  return {
    provider,
    baseUrl: userBaseUrl,
    pendingConfirmationHost: host,
  };
}

export function getAiServerEnvironment(
  settings: AiServerEnvironmentSettings,
  env: NodeJS.ProcessEnv,
): NodeJS.ProcessEnv {
  const provider = (settings.provider || "ollama").toLowerCase().trim();
  const model = settings.model?.trim();
  const baseUrl = settings.baseUrl?.trim();
  const nextEnv: NodeJS.ProcessEnv = {
    ...env,
    AI_PROVIDER: provider,
  };

  if (model) {
    nextEnv.AI_MODEL = model;
    switch (provider) {
      case "deepseek":
        nextEnv.DEEPSEEK_MODEL = model;
        break;
      case "openai":
        nextEnv.OPENAI_MODEL = model;
        break;
      case "ollama":
        nextEnv.OLLAMA_MODEL = model;
        break;
      default:
        break;
    }
  }

  if (baseUrl) {
    switch (provider) {
      case "deepseek":
        nextEnv.DEEPSEEK_BASE_URL = baseUrl;
        break;
      case "openai":
        nextEnv.OPENAI_BASE_URL = baseUrl;
        break;
      case "ollama":
        nextEnv.OLLAMA_BASE_URL = baseUrl;
        break;
      case "custom":
        nextEnv.AI_BASE_URL = baseUrl;
        break;
      default:
        nextEnv.AI_BASE_URL = baseUrl;
        break;
    }
  }

  return nextEnv;
}

export function getAiConfigurationError(
  provider: string,
  env: NodeJS.ProcessEnv,
  aiEnabled: boolean,
): string | undefined {
  if (!aiEnabled) {
    return "Aegis AI fixes are disabled in settings (aegisAI.ai.enabled = false).";
  }

  switch ((provider || "ollama").toLowerCase()) {
    case "deepseek":
      return env.DEEPSEEK_API_KEY ? undefined : "Missing DEEPSEEK_API_KEY for DeepSeek AI fixes.";
    case "openai":
      return env.OPENAI_API_KEY ? undefined : "Missing OPENAI_API_KEY for OpenAI AI fixes.";
    case "ollama":
      return undefined;
    case "custom":
      if (!env.AI_BASE_URL && !env.AI_API_KEY) {
        return "Missing AI_BASE_URL and AI_API_KEY for custom AI fixes.";
      }
      if (!env.AI_BASE_URL) {
        return "Missing AI_BASE_URL for custom AI fixes.";
      }
      if (!env.AI_API_KEY) {
        return "Missing AI_API_KEY for custom AI fixes.";
      }
      return undefined;
    default:
      return `Unsupported AI provider "${provider}".`;
  }
}
