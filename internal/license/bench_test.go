package license

import (
	"testing"

	"github.com/naman9271/Module-Evidence/internal/testkit/texts"
)

func BenchmarkDetect(b *testing.B) {
	Detect([]byte("warm up"), DefaultConfig())
	for _, id := range []string{"MIT", "Apache-2.0"} {
		text := []byte(texts.License(id))
		if id == "MIT" {
			text = []byte(texts.MIT("The Example Authors"))
		}
		b.Run(id, func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			b.ReportAllocs()
			for b.Loop() {
				if d := Detect(text, DefaultConfig()); d.Determination != Detected {
					b.Fatal(d)
				}
			}
		})
	}
}
