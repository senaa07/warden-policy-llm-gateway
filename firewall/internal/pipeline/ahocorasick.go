package pipeline

// matcher is an Aho-Corasick automaton over byte patterns (design 6.2 embedded-value scan).
type matcher struct {
	next []map[byte]int
	fail []int
	out  [][]int // pattern indexes ending at each state
	pats []string
}

func newMatcher(patterns []string) *matcher {
	m := &matcher{next: []map[byte]int{{}}, fail: []int{0}, out: [][]int{nil}, pats: patterns}
	for i, p := range patterns {
		s := 0
		for j := 0; j < len(p); j++ {
			n, ok := m.next[s][p[j]]
			if !ok {
				n = len(m.next)
				m.next = append(m.next, map[byte]int{})
				m.fail = append(m.fail, 0)
				m.out = append(m.out, nil)
				m.next[s][p[j]] = n
			}
			s = n
		}
		m.out[s] = append(m.out[s], i)
	}
	queue := make([]int, 0, len(m.next))
	for _, n := range m.next[0] {
		queue = append(queue, n)
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for c, n := range m.next[s] {
			f := m.fail[s]
			for f != 0 {
				if _, ok := m.next[f][c]; ok {
					break
				}
				f = m.fail[f]
			}
			if t, ok := m.next[f][c]; ok && t != n {
				m.fail[n] = t
			}
			m.out[n] = append(m.out[n], m.out[m.fail[n]]...)
			queue = append(queue, n)
		}
	}
	return m
}

// find returns the set of pattern indexes occurring in text.
func (m *matcher) find(text string) map[int]bool {
	hits := map[int]bool{}
	s := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		for s != 0 {
			if _, ok := m.next[s][c]; ok {
				break
			}
			s = m.fail[s]
		}
		if n, ok := m.next[s][c]; ok {
			s = n
		}
		for _, p := range m.out[s] {
			hits[p] = true
		}
	}
	return hits
}
