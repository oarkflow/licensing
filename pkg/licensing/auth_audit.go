package licensing

import (
	"context"

	"github.com/oarkflow/licensing/pkg/audit"
)

// wireAuthAudit connects enterprise-auth events to the signed audit
// log. Called from NewServer after initAuditLogger.
func (s *Server) wireAuthAudit() {
	s.lm.Auth().SetAuditHook(func(ctx context.Context, action, userID, username, ip, result string) {
		severity := audit.SeverityInfo
		eventType := audit.EventAdminAction
		if result == "failure" {
			severity = audit.SeverityWarning
			eventType = audit.EventSecurityUnauthorized
		}
		_ = s.auditLogErr(ctx, audit.NewEvent(eventType, severity, action, "enterprise auth: "+action).
			WithActor(userID, "admin", ip).
			WithResource(userID, "admin_user").
			WithResult(result).
			WithMetadata("username", username))
	})
}
