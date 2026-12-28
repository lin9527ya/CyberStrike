package task

import (
	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// Short persisted task states. The wire enum stays in proto; SQLite stores
// these readable short names.
const (
	StateCreated              = "CREATED"
	StatePolicyEval           = "POLICY_EVAL"
	StatePendingApproval      = "PENDING_APPROVAL"
	StateQueued               = "QUEUED"
	StateDispatched           = "DISPATCHED"
	StateRunning              = "RUNNING"
	StateResultReceived       = "RESULT_RECEIVED"
	StateNormalized           = "NORMALIZED"
	StateCommitted            = "COMMITTED"
	StateRejectedPolicy       = "REJECTED_POLICY"
	StateRejectedHuman        = "REJECTED_HUMAN"
	StateInvalidatedStale     = "INVALIDATED_STALE"
	StateCancelledLocal       = "CANCELLED_LOCAL"
	StateExpiredTTL           = "EXPIRED_TTL"
	StateProbingTarget        = "PROBING_TARGET"
	StateUncertainManualCheck = "UNCERTAIN_MANUAL_CHECK"
	StateCancelRequested      = "CANCEL_REQUESTED"
	StateCancelledOnTarget    = "CANCELLED_ON_TARGET"
	StateCompletedAfterCancel = "COMPLETED_AFTER_CANCEL"
	StateFailed               = "FAILED"
	StateCancelledPreempted   = "CANCELLED_PREEMPTED"
	StateUncertainSessionLost = "UNCERTAIN_SESSION_LOST"
)

func stateShort(s pb.TaskState) string {
	switch s {
	case pb.TaskState_TASK_STATE_CREATED:
		return StateCreated
	case pb.TaskState_TASK_STATE_POLICY_EVAL:
		return StatePolicyEval
	case pb.TaskState_TASK_STATE_PENDING_APPROVAL:
		return StatePendingApproval
	case pb.TaskState_TASK_STATE_QUEUED:
		return StateQueued
	case pb.TaskState_TASK_STATE_DISPATCHED:
		return StateDispatched
	case pb.TaskState_TASK_STATE_RUNNING:
		return StateRunning
	case pb.TaskState_TASK_STATE_RESULT_RECEIVED:
		return StateResultReceived
	case pb.TaskState_TASK_STATE_NORMALIZED:
		return StateNormalized
	case pb.TaskState_TASK_STATE_COMMITTED:
		return StateCommitted
	case pb.TaskState_TASK_STATE_REJECTED_POLICY:
		return StateRejectedPolicy
	case pb.TaskState_TASK_STATE_REJECTED_HUMAN:
		return StateRejectedHuman
	case pb.TaskState_TASK_STATE_INVALIDATED_STALE:
		return StateInvalidatedStale
	case pb.TaskState_TASK_STATE_CANCELLED_LOCAL:
		return StateCancelledLocal
	case pb.TaskState_TASK_STATE_EXPIRED_TTL:
		return StateExpiredTTL
	case pb.TaskState_TASK_STATE_PROBING_TARGET:
		return StateProbingTarget
	case pb.TaskState_TASK_STATE_UNCERTAIN_MANUAL_CHECK:
		return StateUncertainManualCheck
	case pb.TaskState_TASK_STATE_CANCEL_REQUESTED:
		return StateCancelRequested
	case pb.TaskState_TASK_STATE_CANCELLED_ON_TARGET:
		return StateCancelledOnTarget
	case pb.TaskState_TASK_STATE_COMPLETED_AFTER_CANCEL:
		return StateCompletedAfterCancel
	case pb.TaskState_TASK_STATE_FAILED:
		return StateFailed
	case pb.TaskState_TASK_STATE_CANCELLED_PREEMPTED:
		return StateCancelledPreempted
	case pb.TaskState_TASK_STATE_UNCERTAIN_SESSION_LOST:
		return StateUncertainSessionLost
	default:
		return "UNSPECIFIED"
	}
}

func stateFromShort(s string) pb.TaskState {
	switch s {
	case StateCreated:
		return pb.TaskState_TASK_STATE_CREATED
	case StatePolicyEval:
		return pb.TaskState_TASK_STATE_POLICY_EVAL
	case StatePendingApproval:
		return pb.TaskState_TASK_STATE_PENDING_APPROVAL
	case StateQueued:
		return pb.TaskState_TASK_STATE_QUEUED
	case StateDispatched:
		return pb.TaskState_TASK_STATE_DISPATCHED
	case StateRunning:
		return pb.TaskState_TASK_STATE_RUNNING
	case StateResultReceived:
		return pb.TaskState_TASK_STATE_RESULT_RECEIVED
	case StateNormalized:
		return pb.TaskState_TASK_STATE_NORMALIZED
	case StateCommitted:
		return pb.TaskState_TASK_STATE_COMMITTED
	case StateRejectedPolicy:
		return pb.TaskState_TASK_STATE_REJECTED_POLICY
	case StateRejectedHuman:
		return pb.TaskState_TASK_STATE_REJECTED_HUMAN
	case StateInvalidatedStale:
		return pb.TaskState_TASK_STATE_INVALIDATED_STALE
	case StateCancelledLocal:
		return pb.TaskState_TASK_STATE_CANCELLED_LOCAL
	case StateExpiredTTL:
		return pb.TaskState_TASK_STATE_EXPIRED_TTL
	case StateProbingTarget:
		return pb.TaskState_TASK_STATE_PROBING_TARGET
	case StateUncertainManualCheck:
		return pb.TaskState_TASK_STATE_UNCERTAIN_MANUAL_CHECK
	case StateCancelRequested:
		return pb.TaskState_TASK_STATE_CANCEL_REQUESTED
	case StateCancelledOnTarget:
		return pb.TaskState_TASK_STATE_CANCELLED_ON_TARGET
	case StateCompletedAfterCancel:
		return pb.TaskState_TASK_STATE_COMPLETED_AFTER_CANCEL
	case StateFailed:
		return pb.TaskState_TASK_STATE_FAILED
	case StateCancelledPreempted:
		return pb.TaskState_TASK_STATE_CANCELLED_PREEMPTED
	case StateUncertainSessionLost:
		return pb.TaskState_TASK_STATE_UNCERTAIN_SESSION_LOST
	default:
		return pb.TaskState_TASK_STATE_UNSPECIFIED
	}
}

// IsTerminal reports whether no further automatic transition is expected.
func IsTerminal(s pb.TaskState) bool {
	switch s {
	case pb.TaskState_TASK_STATE_COMMITTED,
		pb.TaskState_TASK_STATE_REJECTED_POLICY,
		pb.TaskState_TASK_STATE_REJECTED_HUMAN,
		pb.TaskState_TASK_STATE_INVALIDATED_STALE,
		pb.TaskState_TASK_STATE_CANCELLED_LOCAL,
		pb.TaskState_TASK_STATE_EXPIRED_TTL,
		pb.TaskState_TASK_STATE_UNCERTAIN_MANUAL_CHECK,
		pb.TaskState_TASK_STATE_CANCELLED_ON_TARGET,
		pb.TaskState_TASK_STATE_COMPLETED_AFTER_CANCEL,
		pb.TaskState_TASK_STATE_FAILED,
		pb.TaskState_TASK_STATE_CANCELLED_PREEMPTED,
		pb.TaskState_TASK_STATE_UNCERTAIN_SESSION_LOST:
		return true
	default:
		return false
	}
}

func deliveryShort(d pb.DeliverySemantics) string {
	switch d {
	case pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE:
		return "AT_LEAST_ONCE"
	case pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE:
		return "AT_MOST_ONCE"
	default:
		return "AT_LEAST_ONCE"
	}
}

func deliveryFromShort(s string) pb.DeliverySemantics {
	switch s {
	case "AT_MOST_ONCE":
		return pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE
	case "AT_LEAST_ONCE":
		return pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE
	default:
		return pb.DeliverySemantics_DELIVERY_SEMANTICS_UNSPECIFIED
	}
}

func errorCodeShort(c pb.SemanticErrorCode) string {
	switch c {
	case pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK:
		return "OK"
	case pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_ACCESS_DENIED:
		return "ACCESS_DENIED"
	case pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_EDR_BLOCKED:
		return "EDR_BLOCKED"
	case pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_NOT_FOUND:
		return "NOT_FOUND"
	case pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_TIMEOUT:
		return "TIMEOUT"
	case pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_PLUGIN_CRASHED:
		return "PLUGIN_CRASHED"
	case pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_CANCELLED:
		return "CANCELLED"
	case pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_INVALID_PARAMS:
		return "INVALID_PARAMS"
	case pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_STALE_FENCING_TOKEN:
		return "STALE_FENCING_TOKEN"
	default:
		return "INTERNAL"
	}
}

func errorCodeFromShort(s string) pb.SemanticErrorCode {
	switch s {
	case "OK":
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK
	case "ACCESS_DENIED":
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_ACCESS_DENIED
	case "EDR_BLOCKED":
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_EDR_BLOCKED
	case "NOT_FOUND":
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_NOT_FOUND
	case "TIMEOUT":
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_TIMEOUT
	case "PLUGIN_CRASHED":
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_PLUGIN_CRASHED
	case "CANCELLED":
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_CANCELLED
	case "INVALID_PARAMS":
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_INVALID_PARAMS
	case "STALE_FENCING_TOKEN":
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_STALE_FENCING_TOKEN
	case "INTERNAL":
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_INTERNAL
	default:
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_UNSPECIFIED
	}
}

func actorKindShort(k pb.ActorKind) string {
	switch k {
	case pb.ActorKind_ACTOR_KIND_HUMAN:
		return "HUMAN"
	case pb.ActorKind_ACTOR_KIND_AI_AGENT:
		return "AI_AGENT"
	case pb.ActorKind_ACTOR_KIND_SERVICE:
		return "SERVICE"
	default:
		return "HUMAN"
	}
}

func actorKindFromShort(s string) pb.ActorKind {
	switch s {
	case "AI_AGENT":
		return pb.ActorKind_ACTOR_KIND_AI_AGENT
	case "SERVICE":
		return pb.ActorKind_ACTOR_KIND_SERVICE
	default:
		return pb.ActorKind_ACTOR_KIND_HUMAN
	}
}
