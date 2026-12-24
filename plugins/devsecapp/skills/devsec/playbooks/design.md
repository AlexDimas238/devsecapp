# Design - a screen that belongs to this product

## 1. Respect what exists
Look for the design system, brand colors, fonts, tokens and components. If they exist, they win: improve hierarchy, spacing, states and wording inside them. Free visual exploration is only for new products or when the user asks for a new direction.

## 2. Understand the screen
Who uses it, on what device, to do what, how often, and the one thing they must see first. A daily operational tool needs density and speed; a sales page needs a point of view.

## 3. Plan before code
For a new direction, write a short plan: four to six named colors with values, typefaces and roles, layout in words or a rough sketch, and the single element that makes it memorable. Check it: if the same plan would fit any other product, change it. Common signs of a generic page: identical rounded cards, decorative gradients, capital-letter labels above every title, numbers on things that are not a sequence, entrance animation everywhere, one word in the title in another color.

## 4. Build the complete screen
- Real content in the user's words, not placeholder text. Buttons say what happens ("Salvar alterações"), and keep the same verb in the confirmation.
- Every state: loading, empty, error, success, disabled, long text, many items. An empty screen says what to do next; an error says what happened and how to solve it.
- Works from 320 px wide, by keyboard, with visible focus, AA contrast, 24 px minimum targets (44 px preferred on touch), and reduced motion respected.
- Motion only to explain a change.

## 5. Check
Look at it at phone and desktop size when the environment allows screenshots, remove one thing that does no work, then run `ux-tester`. In guide mode, deliver through `build.md` steps.
