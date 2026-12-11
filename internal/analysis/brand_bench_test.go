package analysis

import (
	"testing"

	"safe-zone/internal/config"
)

func BenchmarkLevenshteinDistance(b *testing.B) {
	s1 := "google"
	s2 := "go0g1e"
	for b.Loop() {
		LevenshteinDistance(s1, s2)
	}
}

func BenchmarkWeightedLevenshteinDistance(b *testing.B) {
	s1 := "facebook"
	s2 := "faceb0ok"
	for b.Loop() {
		WeightedLevenshteinDistance(s1, s2)
	}
}

func BenchmarkToSkeleton(b *testing.B) {
	s := "аpple" // 'a' is cyrillic
	for b.Loop() {
		ToSkeleton(s)
	}
}

func BenchmarkLevenshteinDistanceCappedASCII(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		LevenshteinDistanceCapped("goofle", "google", 2)
	}
}

func BenchmarkWeightedLevenshteinDistanceCappedASCII(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		WeightedLevenshteinDistanceCapped("faceb00k", "facebook", 1.5)
	}
}

func BenchmarkToSkeletonASCII(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		ToSkeleton("secure-login-wallet-example.com")
	}
}

func BenchmarkShannonEntropyASCII(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		ShannonEntropy("xkcdjqpvzqmw")
	}
}

func BenchmarkIsTrustedBrandSuffixMiss(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		_ = IsTrustedBrandSuffix("secure-login-wallet-example.com", localBrandSeed)
	}
}

func BenchmarkAnalyzerTrustedBrands(b *testing.B) {
	analyzer := NewAnalyzerWithBrandStore(config.DefaultAnalysisConfig(), nil)
	b.ReportAllocs()
	for b.Loop() {
		_ = analyzer.trustedBrands()
	}
}

func BenchmarkEnglishBigramRatioASCII(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		englishBigramRatio("xkcdjqpvzqmw")
	}
}
