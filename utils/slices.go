package utils

// Difference returns all entries in aSet that are not in bSet
func Difference[T comparable](aSet, bSet []T) []T {

	// build a set out of all b values for quick O(1) lookup
	excluded := make(map[T]struct{}, len(bSet))
	for _, b := range bSet {
		excluded[b] = struct{}{}
	}

	result := make([]T, 0, len(aSet))

	for _, a := range aSet {
		if _, ok := excluded[a]; ok {
			continue
		}
		result = append(result, a)
	}

	return result
}
