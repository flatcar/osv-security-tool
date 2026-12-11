// Package greeting builds the message the CLI prints.
package greeting

import "fmt"

// For returns the greeting for name.
func For(name string) string {
	return fmt.Sprintf("Hello, %s!", name)
}
