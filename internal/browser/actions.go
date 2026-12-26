package browser

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/go-rod/rod/lib/input"
	"github.com/go-rod/rod/lib/proto"
)

var allowedScrollDirs = map[string]bool{
	"up":    true,
	"down":  true,
	"left":  true,
	"right": true,
}

var allowedPressKeyMap = map[string]input.Key{
	"Enter":      input.Enter,
	"Tab":        input.Tab,
	"Escape":     input.Escape,
	"Space":      input.Space,
	"Backspace":  input.Backspace,
	"ArrowUp":    input.ArrowUp,
	"ArrowDown":  input.ArrowDown,
	"ArrowLeft":  input.ArrowLeft,
	"ArrowRight": input.ArrowRight,
	"PageDown":   input.PageDown,
	"PageUp":     input.PageUp,
	"Home":       input.Home,
	"End":        input.End,
}

func validateCoords(x, y, vw, vh int) error {
	if x < 0 || y < 0 {
		return wrapEngineError(CategoryActionForbidden, "坐标不能为负数", nil)
	}
	if vw > 0 && x > vw {
		return wrapEngineError(CategoryActionForbidden, "点击横坐标超出视口范围", nil)
	}
	if vh > 0 && y > vh {
		return wrapEngineError(CategoryActionForbidden, "点击纵坐标超出视口范围", nil)
	}
	return nil
}

// validateFillAction enforces all local safety invariants before filling an @eN
// text input via CDP.
func validateFillAction(refs map[string]Ref, rawRef, text string, approved bool) (Ref, error) {
	if !approved {
		return Ref{}, wrapEngineError(CategoryActionForbidden, "未经本地策略批准禁止模型填写表单字段", nil)
	}
	id, ok := NormalizeRef(rawRef)
	if !ok {
		return Ref{}, wrapEngineError(CategoryActionForbidden, "fill 需要合法的 @eN 元素引用", nil)
	}
	if refs == nil {
		return Ref{}, ErrStaleRef
	}
	ref, exists := refs[id]
	if !exists {
		return Ref{}, ErrStaleRef
	}
	if !IsSafeEditableRef(ref) {
		return Ref{}, wrapEngineError(CategoryActionForbidden, "禁止模型向敏感字段或非输入控件填写内容", nil)
	}
	if strings.TrimSpace(text) == "" || len(text) > 512 {
		return Ref{}, wrapEngineError(CategoryActionForbidden, "fill 文本长度超出限制", nil)
	}
	if digitsOnly(text) && (len(strings.TrimSpace(text)) == 6 || len(strings.TrimSpace(text)) == 8) {
		return Ref{}, wrapEngineError(CategoryActionForbidden, "禁止模型填写疑似 OTP 验证码", nil)
	}
	return ref, nil
}

func (s *rodSession) invalidateAXRefsLocked() {
	s.axRefs = nil
}

func (s *rodSession) resolveRefCenterLocked(ctx context.Context, ref Ref) (proto.Point, error) {
	if ref.BackendDOMNodeID != 0 && s.page != nil {
		p := s.page.Context(ctx)
		_ = (proto.DOMScrollIntoViewIfNeeded{BackendNodeID: ref.BackendDOMNodeID}).Call(p)
		if quadsRes, err := (proto.DOMGetContentQuads{BackendNodeID: ref.BackendDOMNodeID}).Call(p); err == nil && quadsRes != nil {
			for _, quad := range quadsRes.Quads {
				if len(quad) >= 8 && quad.Area() > 0 {
					return quad.Center(), nil
				}
			}
		}
		if boxRes, err := (proto.DOMGetBoxModel{BackendNodeID: ref.BackendDOMNodeID}).Call(p); err == nil && boxRes != nil && boxRes.Model != nil {
			if len(boxRes.Model.Content) >= 8 && boxRes.Model.Content.Area() > 0 {
				return boxRes.Model.Content.Center(), nil
			}
			if len(boxRes.Model.Border) >= 8 && boxRes.Model.Border.Area() > 0 {
				return boxRes.Model.Border.Center(), nil
			}
		}
		if resolved, err := (proto.DOMResolveNode{BackendNodeID: ref.BackendDOMNodeID}).Call(p); err == nil && resolved != nil && resolved.Object != nil && resolved.Object.ObjectID != "" {
			objectID := resolved.Object.ObjectID
			defer func() {
				_ = (proto.RuntimeReleaseObject{ObjectID: objectID}).Call(p)
			}()
			callRes, callErr := (proto.RuntimeCallFunctionOn{
				ObjectID: objectID,
				FunctionDeclaration: `function() {
  if (typeof this.scrollIntoView === 'function') {
    this.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'});
  }
  const r = this.getBoundingClientRect();
  return {x: r.left + r.width / 2, y: r.top + r.height / 2, w: r.width, h: r.height};
}`,
				ReturnByValue: true,
			}).Call(p)
			if callErr == nil && callRes != nil && callRes.Result != nil {
				var rect struct {
					X float64 `json:"x"`
					Y float64 `json:"y"`
					W float64 `json:"w"`
					H float64 `json:"h"`
				}
				if json.Unmarshal([]byte(callRes.Result.Value.JSON("", "")), &rect) == nil && rect.W > 0 && rect.H > 0 {
					return proto.Point{X: rect.X, Y: rect.Y}, nil
				}
			}
		}
	}
	if ref.Box != nil && ref.Box.Width > 0 && ref.Box.Height > 0 {
		return proto.Point{
			X: ref.Box.X + ref.Box.Width/2,
			Y: ref.Box.Y + ref.Box.Height/2,
		}, nil
	}
	return proto.Point{}, ErrStaleRef
}

func (s *rodSession) execMutatingActionLocked(ctx context.Context, fn func() error) error {
	// Invalidate current @eN refs as soon as a mutating action starts so even a
	// partial action forces a fresh snapshot before any subsequent ref click.
	s.axRefs = nil
	if err := fn(); err != nil {
		return err
	}
	if err := s.authorized(ctx); err != nil {
		return ErrOriginViolation
	}
	return nil
}

// executeNativeActionLocked validates and executes a single allowlisted VLM
// action directly over go-rod CDP without spawning any external CLI process.
func (s *rodSession) executeNativeActionLocked(ctx context.Context, d llm.Decision) error {
	if s.page == nil {
		return wrapEngineError(CategoryCommandFailed, "浏览器页面未就绪", nil)
	}
	if err := s.authorized(ctx); err != nil {
		return ErrOriginViolation
	}
	p := s.page.Context(ctx)

	switch d.Action {
	case llm.ActionClickRef:
		id, ok := NormalizeRef(d.Ref)
		if !ok {
			return wrapEngineError(CategoryActionForbidden, "click_ref 需要合法的 @eN 元素引用", nil)
		}
		if s.axRefs == nil {
			return ErrStaleRef
		}
		ref, exists := s.axRefs[id]
		if !exists {
			return ErrStaleRef
		}
		return s.execMutatingActionLocked(ctx, func() error {
			pt, err := s.resolveRefCenterLocked(ctx, ref)
			if err != nil {
				return err
			}
			if err := p.Mouse.MoveLinear(pt, 3); err != nil {
				return wrapEngineError(CategoryCommandFailed, "移动鼠标到目标元素失败", err)
			}
			if err := p.Mouse.Click(proto.InputMouseButtonLeft, 1); err != nil {
				return wrapEngineError(CategoryCommandFailed, "点击目标元素失败", err)
			}
			return nil
		})

	case llm.ActionClick:
		if err := validateCoords(d.X, d.Y, s.viewportWidth, s.viewportHeight); err != nil {
			return err
		}
		return s.execMutatingActionLocked(ctx, func() error {
			pt := proto.Point{X: float64(d.X), Y: float64(d.Y)}
			if err := p.Mouse.MoveLinear(pt, 3); err != nil {
				return wrapEngineError(CategoryCommandFailed, "移动鼠标失败", err)
			}
			if err := p.Mouse.Click(proto.InputMouseButtonLeft, 1); err != nil {
				return wrapEngineError(CategoryCommandFailed, "点击坐标失败", err)
			}
			return nil
		})

	case llm.ActionDrag:
		if err := validateCoords(d.X, d.Y, s.viewportWidth, s.viewportHeight); err != nil {
			return err
		}
		if err := validateCoords(d.X2, d.Y2, s.viewportWidth, s.viewportHeight); err != nil {
			return err
		}
		path := BezierPath(Point{float64(d.X), float64(d.Y)}, Point{float64(d.X2), float64(d.Y2)}, 8, s.random)
		return s.execMutatingActionLocked(ctx, func() error {
			start := proto.Point{X: float64(d.X), Y: float64(d.Y)}
			if err := p.Mouse.MoveTo(start); err != nil {
				return wrapEngineError(CategoryCommandFailed, "拖拽起点移动失败", err)
			}
			if err := p.Mouse.Down(proto.InputMouseButtonLeft, 1); err != nil {
				return wrapEngineError(CategoryCommandFailed, "拖拽按下失败", err)
			}
			released := false
			defer func() {
				if released {
					return
				}
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = s.page.Context(cleanupCtx).Mouse.Up(proto.InputMouseButtonLeft, 1)
			}()
			for _, pt := range path {
				target := proto.Point{X: math.Round(pt.X), Y: math.Round(pt.Y)}
				if err := p.Mouse.MoveTo(target); err != nil {
					return wrapEngineError(CategoryCommandFailed, "拖拽移动失败", err)
				}
				if err := Sleep(ctx, 20*time.Millisecond); err != nil {
					return err
				}
			}
			released = true
			if err := p.Mouse.Up(proto.InputMouseButtonLeft, 1); err != nil {
				return wrapEngineError(CategoryCommandFailed, "拖拽松开失败", err)
			}
			return nil
		})

	case llm.ActionScroll:
		dir := strings.ToLower(strings.TrimSpace(d.Direction))
		if !allowedScrollDirs[dir] {
			return wrapEngineError(CategoryActionForbidden, "scroll 仅允许 up/down/left/right", nil)
		}
		px := d.Pixels
		if px <= 0 {
			px = 400
		}
		if px > 2000 {
			return wrapEngineError(CategoryActionForbidden, "scroll 距离超出允许上限", nil)
		}
		var dx, dy float64
		switch dir {
		case "up":
			dy = -float64(px)
		case "down":
			dy = float64(px)
		case "left":
			dx = -float64(px)
		case "right":
			dx = float64(px)
		}
		return s.execMutatingActionLocked(ctx, func() error {
			outcome := ScrollOutcome{Direction: dir}
			defer func() {
				s.mu.Lock()
				s.lastScroll = outcome
				s.mu.Unlock()
			}()

			targetX := float64(s.viewportWidth) / 2
			targetY := float64(s.viewportHeight) / 2
			if targetX <= 0 {
				targetX = 640
			}
			if targetY <= 0 {
				targetY = 450
			}

			if evalRes, evalErr := p.Eval(scrollContainerScript, dir, px, s.options.AllowedOrigins); evalErr == nil && evalRes != nil {
				var sr struct {
					Moved   bool `json:"moved"`
					DeltaX  int  `json:"deltaX"`
					DeltaY  int  `json:"deltaY"`
					TargetX int  `json:"targetX"`
					TargetY int  `json:"targetY"`
				}
				if json.Unmarshal([]byte(evalRes.Value.JSON("", "")), &sr) == nil {
					if sr.TargetX > 0 && (s.viewportWidth <= 0 || sr.TargetX < s.viewportWidth) {
						targetX = float64(sr.TargetX)
					}
					if sr.TargetY > 0 && (s.viewportHeight <= 0 || sr.TargetY < s.viewportHeight) {
						targetY = float64(sr.TargetY)
					}
					if sr.Moved {
						outcome.Moved = true
						outcome.DeltaX = sr.DeltaX
						outcome.DeltaY = sr.DeltaY
						return nil
					}
				}
			}

			// Fallback: move cursor over the detected scrollable container / viewport center
			// and send a wheel scroll, measuring window scroll displacement as well.
			beforePos := s.windowScrollPosLocked(ctx)
			_ = p.Mouse.MoveTo(proto.Point{X: targetX, Y: targetY})
			if err := p.Mouse.Scroll(dx, dy, 4); err != nil {
				return wrapEngineError(CategoryCommandFailed, "页面滚动失败", err)
			}
			afterPos := s.windowScrollPosLocked(ctx)
			actualDX := afterPos.X - beforePos.X
			actualDY := afterPos.Y - beforePos.Y
			if actualDX == 0 && actualDY == 0 {
				_, _ = p.Eval(`(dx, dy) => { try { window.scrollBy(dx, dy); } catch (_) {} }`, dx, dy)
				afterPos = s.windowScrollPosLocked(ctx)
				actualDX = afterPos.X - beforePos.X
				actualDY = afterPos.Y - beforePos.Y
			}
			outcome.DeltaX = actualDX
			outcome.DeltaY = actualDY
			outcome.Moved = actualDX != 0 || actualDY != 0
			return nil
		})

	case llm.ActionPress:
		keyName := strings.TrimSpace(d.Key)
		key, ok := allowedPressKeyMap[keyName]
		if !ok {
			return wrapEngineError(CategoryActionForbidden, "press 按键不在安全白名单内", nil)
		}
		return s.execMutatingActionLocked(ctx, func() error {
			if err := p.Keyboard.Type(key); err != nil {
				return wrapEngineError(CategoryCommandFailed, "按键执行失败", err)
			}
			return nil
		})

	case llm.ActionWait:
		if d.WaitMS < 0 || d.WaitMS > 10000 {
			return wrapEngineError(CategoryActionForbidden, "wait_ms 必须在 0 到 10000 之间", nil)
		}
		if d.WaitMS == 0 {
			return nil
		}
		if err := Sleep(ctx, time.Duration(d.WaitMS)*time.Millisecond); err != nil {
			return err
		}
		if err := s.authorized(ctx); err != nil {
			return ErrOriginViolation
		}
		return nil

	case llm.ActionFill, llm.ActionType:
		if strings.TrimSpace(d.Ref) == "" {
			return ErrActionForbidden
		}
		// 本地策略：仅允许通过有效非敏感 @eN ref 填写非敏感普通文本，凭据绝不走模型填写。
		ref, err := validateFillAction(s.axRefs, d.Ref, d.Text, true)
		if err != nil {
			return err
		}
		return s.execMutatingActionLocked(ctx, func() error {
			return s.fillRefLocked(ctx, ref, d.Text)
		})

	default:
		return ErrActionForbidden
	}
}

func (s *rodSession) fillRefLocked(ctx context.Context, ref Ref, text string) error {
	p := s.page.Context(ctx)
	if ref.BackendDOMNodeID != 0 {
		_ = (proto.DOMScrollIntoViewIfNeeded{BackendNodeID: ref.BackendDOMNodeID}).Call(p)
		if err := (proto.DOMFocus{BackendNodeID: ref.BackendDOMNodeID}).Call(p); err != nil {
			pt, ptErr := s.resolveRefCenterLocked(ctx, ref)
			if ptErr != nil {
				return ptErr
			}
			if clickErr := p.Mouse.MoveLinear(pt, 2); clickErr != nil {
				return wrapEngineError(CategoryCommandFailed, "移动鼠标到输入框失败", clickErr)
			}
			if clickErr := p.Mouse.Click(proto.InputMouseButtonLeft, 1); clickErr != nil {
				return wrapEngineError(CategoryCommandFailed, "聚焦输入框失败", clickErr)
			}
		}
		if resolved, err := (proto.DOMResolveNode{BackendNodeID: ref.BackendDOMNodeID}).Call(p); err == nil && resolved != nil && resolved.Object != nil && resolved.Object.ObjectID != "" {
			objectID := resolved.Object.ObjectID
			_, _ = (proto.RuntimeCallFunctionOn{
				ObjectID: objectID,
				FunctionDeclaration: `function() {
  if (typeof this.select === 'function') { this.select(); }
  if ('value' in this) { this.value = ''; }
}`,
			}).Call(p)
			_ = (proto.RuntimeReleaseObject{ObjectID: objectID}).Call(p)
		}
		if err := (proto.InputInsertText{Text: text}).Call(p); err != nil {
			return wrapEngineError(CategoryCommandFailed, "输入文本失败", err)
		}
		return nil
	}
	pt, err := s.resolveRefCenterLocked(ctx, ref)
	if err != nil {
		return err
	}
	if err := p.Mouse.MoveLinear(pt, 2); err != nil {
		return wrapEngineError(CategoryCommandFailed, "移动鼠标到输入框失败", err)
	}
	if err := p.Mouse.Click(proto.InputMouseButtonLeft, 1); err != nil {
		return wrapEngineError(CategoryCommandFailed, "聚焦输入框失败", err)
	}
	_, _ = p.Eval(`() => {
  const el = document.activeElement;
  if (!el) return;
  if (typeof el.select === 'function') { el.select(); }
  if ('value' in el) { el.value = ''; }
}`)
	if err := (proto.InputInsertText{Text: text}).Call(p); err != nil {
		return wrapEngineError(CategoryCommandFailed, "输入文本失败", err)
	}
	return nil
}
