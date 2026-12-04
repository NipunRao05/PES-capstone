package interceptor

import (
	"github.com/mysqlproxy/internal/session"
	"testing"
)

func TestPreparedOutcomeMetadata(t *testing.T) {
	in := New(1)
	sess := session.New("192.0.2.1:1234")
	in.InterceptStmtPrepare(sess.ID, 1, "SELECT 1")
	in.InterceptStmtExecuteOutcome(sess, 1, QueryOutcome{Verified: true, Success: false, Authority: "backend", ErrorCode: "mysql_1142", SQLState: "42000"})
	event := <-in.Events()
	if !event.OutcomeVerified || event.Success || event.Authority != "backend" || event.ErrorCode != "mysql_1142" || event.SQLState != "42000" || event.StrategyID != "" {
		t.Fatal(event)
	}
}

func TestTextOutcomeCarriesConfiguredWorld(t *testing.T) {
	t.Setenv("HONEYPOT_WORLD_ID", "brightcart_retail_v1")
	t.Setenv("HONEYPOT_WORLD_VERSION", "1")
	in := New(1)
	sess := session.New("192.0.2.1:1234")
	in.InterceptTextQueryOutcome(sess, "SELECT customer_id FROM customers", QueryOutcome{Verified: true, Success: true, Authority: "deception"})
	event := <-in.Events()
	if event.WorldID != "brightcart_retail_v1" || event.WorldVersion != 1 {
		t.Fatal(event)
	}
}
