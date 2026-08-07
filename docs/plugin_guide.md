# kmra Plugin Development & Extensibility Architecture

`kmra` provides a plugin-friendly rule engine design allowing developers to add custom rule registries without modifying core scanner loop logic.

## Dynamic Rule Registration Example

```go
package main

import (
    "context"
    "fmt"
    "github.com/bhuvan-somisetty/kmra/pkg/analyzer"
    "github.com/bhuvan-somisetty/kmra/internal/config"
)

func main() {
    cfg := config.DefaultConfig()
    az := analyzer.New(cfg)

    report, err := az.ScanPath(context.Background(), "./manifests")
    if err != nil {
        panic(err)
    }

    fmt.Printf("Scan Completed! Score: %d/100 (%s)\n", report.Summary.SecurityScore, report.Summary.Grade)
}
```
