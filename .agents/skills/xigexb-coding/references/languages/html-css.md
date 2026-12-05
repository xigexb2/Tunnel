# HTML, CSS, and browser layout

**English** | [简体中文](../zh-CN/languages/html-css.md) | [Standards index](../translations.md)

See [Frontend comments and API documentation](frontend-comments.md) for file headers and code comments.

Each package/directory directly owns at most 20 same-family source files, including tests, declarations, and first-party generated files. Design cohesive subpackages according to the [shared directory standards](../directory-structure.md).

- Use semantic HTML and native controls for actions, navigation and labels; follow [modern web foundations](../web/foundations.md) and [interaction](../web/interaction.md)
- Prefer native controls when suitable; ARIA cannot replace missing keyboard/state behavior
- Align DOM reading/keyboard order; visual CSS reordering must not confuse interaction
- Use project tokens, spacing scales, breakpoints rather than copying arbitrary colors/dimensions
- Prefer Grid/Flex and normal flow over absolute positioning for fixed screenshots
- Design for contents/containers, long Chinese text/English words/numbers, RTL, text zoom
- Keep visible focus and feedback beyond hover; main flows work with touch, keyboard, mouse
- Specify media dimensions/aspect ratios to avoid shifts and meaningful alternate text
- Respect reduced motion, system themes, contrast needs
- Centralize stacking/overlay/z-index scales, focus rings, scroll locking, focus restoration
- Determine the browser/WebView support matrix first; use Baseline as evidence, verify subfeatures and provide tested fallbacks for unsupported container queries, :has() and newer APIs
- Configure autofill, input types/modes, error association, internationalization from actual needs
- Use repository formatting and at most 380 maintained source lines; split large pages along stable component boundaries

Combine [UI/interaction](../product/ui-ux.md), [design systems](../product/design-systems.md), MDN, WCAG.

## Comments and ecosystem libraries

- Use `<!-- ... -->` for HTML file headers and comments on significant structure or template conditions. For HTML documents, preserve the doctype and parser directives. Use `/* ... */` for stylesheet headers and explain non-obvious cascade, layering, tokens and breakpoints. [Shared documentation rules](documentation.md) · [Detailed comment rules](frontend-comments.md)
- Check native browser support and fallbacks before adding polyfills. For component or utility CSS, follow the existing design system and verify focus, layout and responsive behavior in supported browsers. [modern-web-guidance](https://github.com/GoogleChrome/modern-web-guidance/blob/9eb7c2884b645e85d6da1731fcaa96f5146f01a6/skills/modern-web-guidance/SKILL.md)
