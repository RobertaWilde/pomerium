//go:build race

package recoverycode

// raceDetectorEnabled is true when tests run under the Go race detector.
// The strict 100ms performance gate is asserted only for non-race builds;
// race-instrumented runs still execute and log the timings.
const raceDetectorEnabled = true
