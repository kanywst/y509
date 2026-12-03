package model

import "charm.land/bubbles/v2/key"

// keyMap defines all bindings for the TUI. It implements help.KeyMap so the
// help view can render the same source-of-truth bindings.
type keyMap struct {
	Up         key.Binding
	Down       key.Binding
	ScrollUp   key.Binding
	ScrollDown key.Binding
	Left       key.Binding
	Right      key.Binding
	CycleLeft  key.Binding
	CycleRight key.Binding
	Tab        key.Binding
	Search     key.Binding
	Filter     key.Binding
	Validate   key.Binding
	Paths      key.Binding
	Redial     key.Binding
	Export     key.Binding
	Help       key.Binding
	Back       key.Binding
	Yank       key.Binding
	Quit       key.Binding
}

func defaultKeyMap() keyMap {
	return keyMap{
		Up: key.NewBinding(
			key.WithKeys("up", "k"),
			key.WithHelp("↑/k", "up"),
		),
		Down: key.NewBinding(
			key.WithKeys("down", "j"),
			key.WithHelp("↓/j", "down"),
		),
		ScrollUp: key.NewBinding(
			key.WithKeys("K"),
			key.WithHelp("shift-k", "scroll up"),
		),
		ScrollDown: key.NewBinding(
			key.WithKeys("J"),
			key.WithHelp("shift-j", "scroll down"),
		),
		Left: key.NewBinding(
			key.WithKeys("left", "h"),
			key.WithHelp("←/h", "focus list"),
		),
		Right: key.NewBinding(
			key.WithKeys("right", "l"),
			key.WithHelp("→/l", "focus details"),
		),
		CycleLeft: key.NewBinding(
			key.WithKeys("["),
			key.WithHelp("[", "cycle left"),
		),
		CycleRight: key.NewBinding(
			key.WithKeys("]"),
			key.WithHelp("]", "cycle right"),
		),
		Tab: key.NewBinding(
			key.WithKeys("tab"),
			key.WithHelp("tab", "switch focus"),
		),
		Search: key.NewBinding(
			key.WithKeys("/"),
			key.WithHelp("/", "search"),
		),
		Filter: key.NewBinding(
			key.WithKeys("f"),
			key.WithHelp("f", "filter"),
		),
		Validate: key.NewBinding(
			key.WithKeys("v"),
			key.WithHelp("v", "validate"),
		),
		Paths: key.NewBinding(
			key.WithKeys("p"),
			key.WithHelp("p", "trust store paths"),
		),
		// Disabled until SetRedial says there is a server to dial. A disabled
		// binding neither matches nor appears in the help, so a file-backed
		// session never advertises a key that would do nothing.
		Redial: key.NewBinding(
			key.WithKeys("r"),
			key.WithHelp("r", "redial"),
			key.WithDisabled(),
		),
		Export: key.NewBinding(
			key.WithKeys("e"),
			key.WithHelp("e", "export"),
		),
		Help: key.NewBinding(
			key.WithKeys("?"),
			key.WithHelp("?", "help"),
		),
		Back: key.NewBinding(
			key.WithKeys("esc"),
			key.WithHelp("esc", "clear filter"),
		),
		Yank: key.NewBinding(
			key.WithKeys("y"),
			key.WithHelp("y", "copy PEM"),
		),
		Quit: key.NewBinding(
			key.WithKeys("q", "ctrl+c"),
			key.WithHelp("q", "quit"),
		),
	}
}

// ShortHelp implements help.KeyMap for the inline status hints.
func (k keyMap) ShortHelp() []key.Binding {
	return []key.Binding{k.Up, k.Down, k.Tab, k.Search, k.Help, k.Quit}
}

// FullHelp implements help.KeyMap for the dedicated help overlay.
func (k keyMap) FullHelp() [][]key.Binding {
	return [][]key.Binding{
		{k.Up, k.Down, k.Left, k.Right, k.Tab},
		{k.CycleLeft, k.CycleRight, k.ScrollUp, k.ScrollDown},
		{k.Search, k.Filter, k.Yank, k.Validate, k.Paths, k.Redial},
		{k.Back, k.Export, k.Help, k.Quit},
	}
}
