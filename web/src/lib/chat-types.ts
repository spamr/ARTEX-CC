export type ConversationStatus = 'idle' | 'running' | 'error' | 'limited' | 'held'

export interface ChatRateWindow {
  utilization: number
  resets_at?: number
  status?: string
}

export interface ChatRateLimit {
  status: 'allowed' | 'allowed_warning' | 'rejected' | string
  rate_limit_type?: string
  utilization?: number
  resets_at?: number
  windows?: Record<string, ChatRateWindow>
}

export interface ChatModelFallback {
  original_model: string
  fallback_model: string
  category?: string
  scope?: string
  reason?: string
}

export interface ChatRefusal {
  model: string
  category: string
}

export interface ChatHealth {
  requested_model?: string
  model?: string
  model_mismatch?: boolean
  rate_limit?: ChatRateLimit
  background_tasks?: number
  api_retries?: number
  last_retry_error?: string
  terminal_reason?: string
  api_error?: string
  error_results?: number
  auth_failed?: boolean
  refusal?: string
  fallback?: ChatModelFallback
}

export interface Conversation {
  id: string
  title: string
  model?: string
  agent?: string
  system_prompt?: string
  session_id?: string
  account_id?: string
  status: ConversationStatus
  health?: ChatHealth
  process_running?: boolean
  created_at: string
  updated_at: string
}

export type ChatEventKind =
  | 'user'
  | 'text'
  | 'thinking'
  | 'tool_use'
  | 'tool_result'
  | 'result'
  | 'error'
  | 'rate_limit'
  | 'api_retry'
  | 'wrapup_hold'
  | 'approval'
  | 'notice'
  | 'model_fallback'
  | 'refusal'

export interface ChatUsage {
  input_tokens: number
  output_tokens: number
  cache_read_tokens?: number
  cache_creation_tokens?: number
  cost_usd?: number
  duration_ms?: number
  num_turns?: number
}

export interface ChatWrapupHold {
  level: 'soft' | 'hard'
  window: string
  reason: string
  utilization?: number
  resets_at?: string
  last_reset?: string
}

export interface ChatApproval {
  id: string
  tool_name: string
  input?: Record<string, unknown>
  rule: string
  risk?: { score: number; level: 'low' | 'medium' | 'high'; reasons?: string[] }
  dir?: string
  files?: { path: string; size?: number; sha256?: string; note?: string }[]
  files_notes?: string[]
  files_unread?: string[]
  files_same_name?: boolean
}

export interface ChatEvent {
  seq: number
  kind: ChatEventKind
  text?: string
  tool_name?: string
  tool_id?: string
  input?: Record<string, unknown>
  is_error?: boolean
  usage?: ChatUsage
  parent_tool_use_id?: string
  message_id?: string
  supersedes?: string[]
  rate_limit?: ChatRateLimit
  stop_reason?: string
  terminal_reason?: string
  api_error?: string
  api_error_status?: number
  api_error_type?: string
  wrapup?: ChatWrapupHold
  approval?: ChatApproval
  fallback?: ChatModelFallback
  refusal?: ChatRefusal
  time: string
}

export interface SendMessageRequest {
  message: string
}

export interface CreateConversationRequest {
  title?: string
  model?: string
  agent?: string
  system_prompt?: string
  account_id?: string
}

export interface UpdateConversationRequest {
  title?: string
  model?: string
  agent?: string
  account_id?: string
}