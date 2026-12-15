// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package s3select

import (
	"fmt"
	"testing"
)

func TestJSONDocumentRootArray(t *testing.T) {
	const doc = `[{"name":"apple","qty":8},{"name":"pear","qty":3}]`
	const request = `<SelectObjectContentRequest>
		<Expression>%s</Expression><ExpressionType>SQL</ExpressionType>
		<InputSerialization><JSON><Type>DOCUMENT</Type></JSON></InputSerialization>
		<OutputSerialization><CSV/></OutputSerialization>
	</SelectObjectContentRequest>`
	for _, tc := range []struct{ name, input, query, want string }{
		{"single", doc, `SELECT s.name FROM S3Object[*] s WHERE s.qty > 4`, "apple\n"},
		{"double", doc, `SELECT s.name FROM S3Object[*][*] s WHERE s.qty > 4`, "apple\n"},
		{"aggregate", doc, `SELECT SUM(s.qty) FROM S3Object[*] s`, "11\n"},
		{"empty", `[]`, `SELECT * FROM S3Object[*] s`, ""},
		{"limit", doc, `SELECT s.name FROM S3Object[*] s LIMIT 1`, "apple\n"},
		{"scalar", `[1,2,3]`, `SELECT s._1 FROM S3Object[*][*] s`, "1\n2\n3\n"},
		{"path", `{"items":` + doc + `}`, `SELECT s.name FROM S3Object[*].items[*] s`, "apple\npear\n"},
		{"nested", `[{"items":` + doc + `}]`, `SELECT s.name FROM S3Object[*][*].items[*] s`, "apple\npear\n"},
		{"literal-column", `{"_1":"actual"}`, `SELECT s._1 FROM S3Object[*] s`, "actual\n"},
		{"no-wildcard", `[1,2,3]`, `SELECT * FROM S3Object`, "\"[1,2,3]\"\n"},
		{"mixed-documents", doc + "\n" + `{"name":"banana"}`, `SELECT s.name FROM S3Object[*] s`, "apple\npear\nbanana\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := evaluateSelectForTest(t, []byte(fmt.Sprintf(request, tc.query)), []byte(tc.input))
			if err != nil || string(got) != tc.want {
				t.Fatalf("got %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}
