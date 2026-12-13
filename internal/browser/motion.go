package browser

import (
	"math"
	"math/rand"
)

type Point struct{ X, Y float64 }

// BezierPath 生成平滑轨迹；随机源由调用方独占，测试可以固定种子。
func BezierPath(start, end Point, steps int, random *rand.Rand) []Point {
	if steps < 2 {
		steps = 2
	}
	if steps > 240 {
		steps = 240
	}
	if random == nil {
		random = rand.New(rand.NewSource(1))
	}
	dx, dy := end.X-start.X, end.Y-start.Y
	bend := math.Min(math.Hypot(dx, dy)*0.15, 40) * (random.Float64()*2 - 1)
	length := math.Hypot(dx, dy)
	nx, ny := 0.0, 0.0
	if length > 0 {
		nx, ny = -dy/length, dx/length
	}
	c1 := Point{start.X + dx/3 + nx*bend, start.Y + dy/3 + ny*bend}
	c2 := Point{start.X + 2*dx/3 + nx*bend, start.Y + 2*dy/3 + ny*bend}
	out := make([]Point, steps)
	for i := range out {
		t := float64(i) / float64(steps-1)
		t = t * t * (3 - 2*t)
		u := 1 - t
		out[i] = Point{u*u*u*start.X + 3*u*u*t*c1.X + 3*u*t*t*c2.X + t*t*t*end.X, u*u*u*start.Y + 3*u*u*t*c1.Y + 3*u*t*t*c2.Y + t*t*t*end.Y}
	}
	out[0], out[len(out)-1] = start, end
	return out
}
