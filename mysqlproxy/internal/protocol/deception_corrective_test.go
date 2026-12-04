package protocol

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestQualifiedDeceptionTableExtraction(t *testing.T) {
	for _, sql := range []string{
		"SELECT id FROM testdb.employees WHERE id = 1",
		"UPDATE testdb.employees SET salary=1 WHERE id=1",
		"INSERT INTO testdb.employees (id) VALUES (1)",
	} {
		if got := extractDeceptionTableName(sql); got != "employees" {
			t.Fatalf("extractDeceptionTableName(%q)=%q", sql, got)
		}
	}
	if table := extractDeceptionTableName("SELECT customer_id FROM `brightcart_prod`.`customers` LIMIT 1"); table != "customers" {
		t.Fatalf("quoted visible database gave relation hint %q", table)
	}
}

func TestDeceptionRowsPreserveNullAndFixedInteger(t *testing.T) {
	dec := &deceptionDecisionResponse{
		Columns:     []string{"manager_id", "base_salary"},
		ColumnTypes: []string{"integer", "integer"},
		Rows:        []map[string]interface{}{{"manager_id": nil, "base_salary": float64(1052359)}},
	}
	rows := decisionRowsAsMySQLBytes(dec)
	if rows[0][0] != nil {
		t.Fatal("SQL NULL was not preserved")
	}
	if got := string(rows[0][1]); got != "1052359" {
		t.Fatalf("fixed integer rendered as %q", got)
	}
	if got := formatDecisionValue(true, "boolean"); got != "1" {
		t.Fatalf("MySQL boolean text encoding=%q", got)
	}
}

func TestBrightcartResultAdvertisesVisibleColumnOrigin(t *testing.T) {
	t.Setenv("DECEPTION_DATABASE", "brightcart_prod")
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	h := &Handler{clientConn: server}
	done := make(chan error, 1)
	go func() {
		_, err := h.sendMySQLDeceptionResult(&deceptionDecisionResponse{
			Mode: "fake", Columns: []string{"total_amount"}, ColumnTypes: []string{"numeric"},
			Rows:        []map[string]interface{}{{"total_amount": "2389.44"}},
			SourceTable: "orders",
		})
		done <- err
	}()
	packets := make([][]byte, 5)
	for i := range packets {
		var err error
		packets[i], err = h.readPacket(client)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	want := buildMySQLTextRow([]string{"def", "brightcart_prod", "orders", "orders", "total_amount", "total_amount"})
	if !bytes.HasPrefix(packets[1], want) || bytes.Contains(packets[1], []byte("testdb")) {
		t.Fatalf("column metadata has the wrong origin: %x", packets[1])
	}
	if !bytes.Equal(packets[3], writeLenEncString("2389.44")) {
		t.Fatalf("decimal row was not written exactly: %v", packets[3])
	}
}

func TestMutationDecisionWritesMySQLOK(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	h := &Handler{clientConn: server}
	done := make(chan error, 1)
	affected := 1
	go func() {
		_, err := h.sendMySQLDeceptionResult(&deceptionDecisionResponse{
			Mode: "fake", AffectedRows: &affected,
		})
		done <- err
	}()
	header := make([]byte, 4)
	if _, err := client.Read(header); err != nil {
		t.Fatal(err)
	}
	length := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	payload := make([]byte, length)
	if _, err := client.Read(payload); err != nil {
		t.Fatal(err)
	}
	if payload[0] != packetOK || payload[1] != 1 {
		t.Fatalf("expected OK affected_rows=1, got %v", payload)
	}
	if status := binary.LittleEndian.Uint16(payload[3:5]); status != 2 {
		t.Fatalf("unexpected status flags %d", status)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
