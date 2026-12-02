# Kafka Topics
TOPIC_RAW_ALERTS = "raw-alerts"
TOPIC_NORMALIZED = "normalized-events"
TOPIC_ENRICHED = "enriched-events"
TOPIC_INCIDENTS = "incidents"
TOPIC_FAILED = "failed-events"
# Synthetic liveness markers from pipeline-monitor end up here (never in `incidents`)
TOPIC_HEARTBEAT_ACK = "pipeline-heartbeat-ack"
PIPELINE_HEARTBEAT_EVENT_TYPE = "pipeline_heartbeat"

# Redis Key Patterns
REDIS_AGENT_HEARTBEAT = "agent:{name}:heartbeat"
REDIS_DEDUP_PREFIX = "dedup:"
REDIS_INCIDENT_CONTEXT = "incident:{id}:context"

# Agent Names
AGENT_TRIAGE = "triage"
AGENT_INVESTIGATION = "investigation"
AGENT_RESPONSE = "response"
AGENT_CONTAINMENT = "containment"
AGENT_NOTIFICATION = "notification"
AGENT_LEARNING = "learning"

# Agents that receive TaskPlan actions from the Orchestrator
PLAN_AGENTS = [AGENT_TRIAGE, AGENT_INVESTIGATION, AGENT_RESPONSE,
               AGENT_CONTAINMENT, AGENT_NOTIFICATION]
# Every agent that publishes a heartbeat (Learning runs its own loop)
ALL_AGENTS = PLAN_AGENTS + [AGENT_LEARNING]
# Agents whose actions are destructive and are held back until a human
# approves when TaskPlan.approval_required is true
APPROVAL_GATED_AGENTS = [AGENT_RESPONSE, AGENT_CONTAINMENT]

# Severity Levels
SEVERITY_LOW = range(1, 4)
SEVERITY_MEDIUM = range(4, 7)
SEVERITY_HIGH = range(7, 10)
SEVERITY_CRITICAL = 10

# Timeouts
AGENT_HEARTBEAT_TTL = 30        # seconds
AGENT_HEARTBEAT_INTERVAL = 10   # seconds
DEDUP_WINDOW = 60               # seconds
KAFKA_POLL_INTERVAL = 10        # seconds

# Detection Engine
REDIS_CORRELATION_PREFIX = "correlation:"   # correlation:{source_ip}
CORRELATION_WINDOW = 900                     # 15 min kill-chain window
ANOMALY_THRESHOLD = -0.1                     # isolation forest decision_function cutoff