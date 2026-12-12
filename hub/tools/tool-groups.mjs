export const TOOL_GROUPS = {
  core: [
    "list_dir",
    "read_file",
    "write_file",
    "edit_file",
    "batch_read",
    "batch_edit",
    "find_files",
    "grep_search",
    "code_outline",
    "batch_outline",
    "batch_search",
    "fs_manage",
    "system_inspect",
    "run_pipeline",
    "tunnel_preflight"
  ],
  git: [
    "git_inspect",
    "git_action",
    "project_bootstrap"
  ],
  exec: [
    "run_shell",
    "run_script",
    "run_checks",
    "project_diagnostics",
    "manage_process",
    "terminal_session"
  ],
  agents: [
    "dispatch_agent",
    "dispatch_antigravity",
    "dispatch_gemini_cli",
    "list_tasks",
    "get_task_status",
    "wait_task",
    "cancel_task"
  ],
  memory: [
    "local_memory",
    "list_antigravity_conversations",
    "read_conversation_transcript"
  ],
  desktop: [
    "desktop_list_windows",
    "desktop_get_window_state",
    "desktop_get_desktop_state",
    "desktop_bring_to_front",
    "desktop_click",
    "desktop_type_text",
    "desktop_hotkey",
    "desktop_scroll",
    "desktop_clipboard",
    "desktop_run_steps",
    "desktop_drag",
    "desktop_ocr_find",
    "desktop_find_image",
    "desktop_window_control",
    "vision_inspect"
  ],
  browser: [
    "browser_devtools",
    "browser_cua",
    "browser_ask_user"
  ],
  cocos: [
    "cocos_build"
  ],
  mcp_hub: [
    "mcp_hub"
  ]
};

export const ALL_TOOL_GROUP_NAMES = Object.keys(TOOL_GROUPS);

const TOOL_TO_GROUP = new Map();
for (const [group, names] of Object.entries(TOOL_GROUPS)) {
  for (const n of names) TOOL_TO_GROUP.set(n, group);
}

export function normalizeToolGroups(groups) {
  if (!Array.isArray(groups) || groups.length === 0) return null;
  const valid = [...new Set(groups.map((g) => String(g || "").trim().toLowerCase()).filter((g) => ALL_TOOL_GROUP_NAMES.includes(g)))];
  return valid.length ? valid : null;
}

export function getToolGroup(toolName) {
  const name = String(toolName || "");
  if (name.startsWith("mcp_ext_")) return "mcp_hub";
  return TOOL_TO_GROUP.get(name) || "core";
}

export function isToolEnabledForGroups(toolName, enabledGroups) {
  const norm = normalizeToolGroups(enabledGroups);
  if (!norm) return true;
  return norm.includes(getToolGroup(toolName));
}
