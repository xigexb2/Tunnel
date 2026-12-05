# UI, interaction, page, and visual design

**English** | [简体中文](../zh-CN/product/ui-ux.md) | [Standards index](../translations.md)

## UX01 Establish usage context

- Identify users, core tasks, frequency, devices, environment, permissions, information density, success criteria
- Enterprise tools prioritize sustained work, keyboard efficiency, complex tables, batches, audit; consumer products prioritize comprehension, trust, mobile interaction, primary flows
- IoT pages show data freshness, connectivity, confirmation levels rather than substituting animation for device facts
- For new pages establish information architecture, states, layout intent before visual language; local fixes preserve mature systems
- Choose a primary [design system](design-systems.md) rather than inconsistent components/icons/interactions

## UX02 Information architecture and layout

- Give each page a title, primary task/action and distinct secondary/destructive hierarchy/placement
- Organize by task/cognition rather than database-field order
- Give top navigation, sidebars, breadcrumbs, page anchors distinct purposes without crowding content
- Use consistent grids, alignment, spacing, dimensions, density tokens according to the project
- Use cards for meaningful groups rather than shadow containers around every text fragment
- Use wide screens effectively and reprioritize narrow layouts rather than shrinking desktop pages
- Handle long text, extreme numbers, empty fields, localization, zoom without breakage
- Fixed bars/floating buttons must not obscure focus, keyboards, content, safe areas
- Keep existing content stable during loading and reserve media dimensions

## UX03 Colors and themes

- Organize base/semantic/component tokens for backgrounds, surfaces, text, borders, brand, success, warning, error, focus
- Define coherent primary/accent relationships; reserve primary colors for key actions/selection instead of every surface
- Generally check normal text at WCAG AA 4.5:1 and large text at 3:1 using WCAG's large-text definition
- Apply non-text contrast to relevant boundaries/graphics and distinguish disabled/decorative elements from actionable controls
- Pair color with text, icons, shapes rather than red/green alone
- Define light/dark semantic hierarchy separately rather than inversion; remeasure contrast after brand changes
- Reserve error red for actual errors/danger; distinguish warnings/information
- Use gradients, glass, shadows, blur, glow for task needs without compromising reading, performance, hierarchy
- Link color decisions to brand/context/validation rather than universal claims about blue professionalism or purple AI

## UX04 Typography, icons, content

- Maintain limited stable heading/body/support/data hierarchy and verify Chinese/Latin fallback fonts
- Align comparative numbers appropriately and use consistent regional dates, money, units
- Preserve contrast for secondary text rather than extremely light gray
- Standardize icon style/stroke/size; label icon buttons accessibly and prefer text for key actions
- Use users' task language instead of internal exceptions/database names/implementation details
- Label actions specifically, such as Save changes or Export selected devices, rather than ambiguous OK/Action
- Explain what failed and how to recover rather than generic errors/raw stacks
- Check font/image/icon licenses and avoid extracting unauthorized brand assets

### Displaying values with units

Use digits `0–9` for displayed numbers. Localize unit labels and decimal and grouping separators. Prefer a common unit and precision for values users need to compare, such as a chart axis, table column, or comparison card. For an individual reading suitable for scaling, choose an appropriate magnitude from its unit sequence.

| Data type | Units and conversion | Display examples |
| --- | --- | --- |
| Duration | Decompose into days, hours, minutes, and seconds, omitting zero components. Show zero as `0 seconds`. For short latencies, use ns, μs, ms, or s as appropriate. A day in an elapsed duration is 24 hours. | `3600 s → 1 hour`, `3660 s → 1 hour 1 minute`, `3665 s → 1 hour 1 minute 5 seconds`, `1500 ms → 1.5 seconds` |
| Files, memory, and storage | Scale decimal units B, kB, MB, GB, TB, PB in steps of 1000. Scale binary units B, KiB, MiB, GiB, TiB, PiB in steps of 1024. Specify the base if existing product labels use KB. | `1500 B → 1.5 kB`, `1024 B → 1 KiB` (binary) |
| Network rate and file throughput | Scale bit/s, kbit/s, Mbit/s, and Gbit/s in steps of 1000. For byte throughput, use units such as MB/s or MiB/s according to the chosen base. 1 B = 8 bit. | `1000000 bit/s → 1 Mbit/s`, `1048576 B/s → 1 MiB/s` (binary) |
| Counts and quantities | Group digits in full values. Summaries may use localized scales such as K, M, or B. Make precise values available when needed. | `12500 events → 12.5K events` |
| Length and distance | Choose from units such as μm, mm, cm, m, and km for the task. Apply the actual conversion factor. | `100 cm → 1 m`, `1500 m → 1.5 km` |
| Area and volume | Use the square or cube of the length conversion factor. Common liquid-volume units include μL, mL, L, and m³. | `10000 cm² → 1 m²`, `1000000 cm³ → 1 m³`, `1000 mL → 1 L` |
| Mass | Scale μg, mg, g, kg, and t in steps of 1000. | `1500 g → 1.5 kg`, `1000 kg → 1 t` |
| Speed, acceleration, and flow | Choose task-appropriate units such as m/s, km/h, m/s², L/min, and m³/h. Convert the numerator and denominator as needed. | `10 m/s → 36 km/h`, `60 L/min → 3.6 m³/h` |
| Pressure, force, and torque | Choose units such as Pa, kPa, MPa, N, kN, N·m, and kN·m for the expected range. | `1000 Pa → 1 kPa`, `1500 N·m → 1.5 kN·m` |
| Frequency and event rates | Use Hz, kHz, MHz, or GHz for frequency. Keep domain units for rates such as requests or frames per second. | `2000 Hz → 2 kHz`, `60 frames/s` |
| Electrical quantities | Choose units such as μA, mA, A, mV, V, kV, Ω, kΩ, MΩ, pF, nF, and μF for the expected range. | `1500 mA → 1.5 A`, `1000 Ω → 1 kΩ` |
| Power, energy, and electric charge | Use W, kW, or MW for power and J, kJ, Wh, kWh, or MWh for energy. Use Ah, mAh, or C for charge according to the domain. | `1500 W → 1.5 kW`, `1500 Wh → 1.5 kWh`, `1000 mAh → 1 Ah` |
| Engineering and scientific readings | Use the applicable SI prefix for a unit where the domain permits it. Keep logarithmic, calibrated, or business-defined units such as dB, dBm, pH, and lux where the display calls for them. | `0.0002 s → 200 μs`, `2500 lx → 2.5 klx` when scaling is enabled |
| Temperature and angles | Use the domain's fixed unit, such as °C, °F, K, °, or rad. Apply the corresponding formula. In degree-minute-second notation, carry at 60. | `0 °C → 32 °F`, `1.5° → 1°30′` |
| Ratios, percentages, and concentrations | Use a ratio, percent, percentage points, ‰, ppm, ppb, or mg/L as appropriate. Confirm whether the source value is a ratio or a percentage before formatting. | `0.125 → 12.5%` (ratio input), `10% → 12%` is an increase of `2 percentage points` |
| Amounts, prices, and compound metrics | Use currency-specific and business-specific precision. Summaries may use compact scales. Keep the required precision for invoices, inputs, and detail views. Retain the full denominator for unit prices, density, and energy intensity. | `¥12500 → ¥12.5K` (summary), `¥0.75/kWh`, `1.2 kg/m³` |
| Calendars and dates | Interpret dates, timestamps, and month- or year-based intervals using the time zone, calendar, and business rules. | `2026-12-05`, `1 calendar month` |

For units outside the table, identify the quantity, base unit, and conversion factor or formula. Choose automatic scaling, decomposition, or a fixed unit accordingly. With multiplicative scaling, select the unit using the absolute magnitude, then round to business precision and preserve the sign. If rounding reaches the next threshold and scaling is allowed, carry into the larger unit. For example, if `999.96 kB` rounds to `1000.0 kB` at one decimal place, show `1 MB` when trailing zeros are optional. Keep enough precision for small nonzero readings or indicate that they are below the display threshold. Preserve required decimal places for fixed-precision values such as money. Use an explicit placeholder for missing or unavailable values.

Reuse the conversion logic across lists, details, and chart tooltips in the same product area. Sort, filter, and calculate using values in the base unit. Check zero, negative values where applicable, missing values, both sides of each threshold, rounding across thresholds, and comparisons within a column or axis.

## UX05 Forms and editing

- Keep labels visible, placeholders illustrative, requirements/formats understandable before action
- Match input types, keyboards, units, ranges, defaults, autofill to actual data
- Validate after appropriate interaction and on submission; synchronize visual and accessible error states and focus the first error or summary; see [web interaction](../web/interaction.md)
- Associate errors with fields, preserve input, provide fixes/error summaries
- Align frontend/backend validation; client checks improve UX rather than replacing server checks
- Distinguish unchanged, saving, saved, failed, conflict; repeated clicks must not duplicate side effects
- Handle unsaved navigation by loss risk with recovery/drafts/confirmation rather than dialogs everywhere
- Explain objects/counts/consequences for destructive actions; favor undo for low-risk reversible operations

## UX06 Tables, search, batches

- Prioritize columns by tasks and control density, pinning, overflow rather than exposing all database fields
- Keep filters, sorting, pages consistent with URLs/back navigation and shareable queries when useful
- Distinguish no input, no matches, request failure, forbidden instead of one empty state
- Specify current-page, selected-item, all-matching selection scope/count across pages
- Show partial success, reasons, retry scope, audits for batches rather than hiding failed items behind one toast
- Use server queries, pagination, virtualization for large data and verify keyboard/screen-reader behavior
- Track asynchronous exports with progress/result location, expiry, permission changes, timeouts

## UX07 States, feedback, async work

Consider applicable initial, loading, empty, normal, partial, forbidden, offline, timeout, failed, successful, unknown-result states for every main flow.

- Load only necessary regions, preserve useful contents, match skeletons to actual layout
- Track long tasks and offer working cancellation only where supported
- Match feedback to actual confirmation levels; dispatch, payment acceptance, execution are distinct
- Use toasts for transient noncritical information; retain important errors/pending work in recoverable locations
- Use optimistic updates only for suitable reversible risk and restore/explain failures
- Provide weak/offline retry, drafts, recovery, freshness without encouraging duplicate unknown-result submissions

## UX08 Navigation and interaction

- Links navigate/buttons act; preserve browser back, new tabs, meaningful URLs
- Dialogs serve short tasks; prefer pages/appropriate drawers for complex multistep editing
- Select native dialog or popover semantics for the task and verify focus entry, modal containment, Esc, light-dismiss, background interaction and restoration; see [web interaction](../web/interaction.md)
- Main flows work by keyboard with logical order and unobscured focus
- Make shortcuts discoverable without overriding common platform behavior; provide drag alternatives
- Consider touch size/spacing rather than mouse precision alone

## UX09 Accessibility and motion

- Target applicable WCAG 2.2 AA with screen-reader/keyboard validation rather than claiming automatic certification
- Provide names, roles, states, semantic headings, live regions; ARIA must not duplicate/replace native semantics
- Check Web target size against WCAG 2.2's 24 CSS px minimum and exceptions; 44 CSS px can be a more comfortable target
- Use platform-specific iOS/Android sizes; pt, dp, CSS px are not interchangeable
- Motion explains transitions/spatial relationships/feedback with consistent timing/easing rather than mandatory hero animation
- Respect reduced motion/system settings, prevent flashing, keep essential content understandable without motion
- Verify screen readers, color-vision differences, zoom, imprecise input, high contrast for target users

## UX10 Acceptance

- Use real/representative data for main tasks, long text, extrema, critical states
- Check breakpoints, touch, keyboard, screen readers, themes, text scaling
- Review tokens, spacing, hierarchy, icons, contrast, focus, recoverability
- Document selected systems, components, states, verification for new pages
- Screenshots show one appearance state rather than proving interactions, accessibility, performance, business usability
