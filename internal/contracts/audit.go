package contracts

// Severity ranks the impact of a skill finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// Stable identifiers for skill audit rules.
const (
	SK001 = "SK001"
	SK002 = "SK002"
	SK003 = "SK003"
	SK004 = "SK004"
	SK005 = "SK005"
	SK006 = "SK006"
	SK007 = "SK007"
	SK008 = "SK008"
	SK009 = "SK009"
	SK010 = "SK010"
)

// SkillFinding identifies one violation without echoing sensitive source text.
type SkillFinding struct {
	RuleID      string   `json:"rule_id"`
	Severity    Severity `json:"severity"`
	File        string   `json:"file"`
	Line        int      `json:"line,omitempty"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation,omitempty"`
}

// SkillAuditReport summarizes a scan of a skill and its supporting files.
type SkillAuditReport struct {
	SchemaVersion string         `json:"schema_version"`
	Path          string         `json:"path"`
	FilesScanned  int            `json:"files_scanned"`
	OK            bool           `json:"ok"`
	Findings      []SkillFinding `json:"findings"`
}
