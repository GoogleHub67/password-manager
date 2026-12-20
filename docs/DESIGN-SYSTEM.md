# MasterKey Design System

## Design intent

MasterKey should feel calm, trustworthy, clear, and human. The interface should be familiar to users of mature password managers without copying another product's brand, proprietary illustrations, exact copy, or pixel-level layouts.

Use Bitwarden and other established password managers as product references for interaction quality, information architecture, and completeness. MasterKey must retain its own visual identity and original assets.

## Typography

- Use a highly legible sans-serif stack with platform-native fallbacks.
- Prefer readable body text (14–16px desktop baseline) and comfortable line height.
- Avoid tiny uppercase labels as the primary way to communicate meaning.
- Use a restrained type scale: page title, section title, body, secondary text, and metadata.
- Use font weight and spacing consistently; do not rely on decorative display fonts for everyday controls.
- Keep numeric and credential fields easy to scan.
- Do not require downloading web fonts at runtime. System fonts preserve offline behavior and avoid unnecessary third-party requests.

Suggested stack: Inter where installed, then Segoe UI Variable/Segoe UI on Windows, system UI fonts on Linux and Android, and generic sans-serif fallback.

## Voice and interface copy

- Write like a thoughtful product, not a diagnostic console.
- Prefer direct, reassuring labels: "Search items", "Save item", "Lock vault", "Saved on this device".
- Explain consequences before destructive or security-sensitive actions.
- Avoid fake certainty. Never claim data is backed up, synchronized, encrypted, or protected by biometrics unless the corresponding backend behavior is active.
- Use sentence case for headings and buttons.
- Error messages should say what happened and what the user can safely do next, without exposing cryptographic internals.
- Empty states should explain the next useful action without marketing fluff.

## Color and surfaces

- Primary identity: deep green with restrained teal and blue accents.
- Red is reserved for destructive actions and meaningful security warnings.
- Use neutral surfaces, subtle borders, and restrained shadows.
- Ensure light and dark themes meet accessible contrast targets.
- Color must not be the only indicator of state.

## Components and interaction

- Consistent input height, label spacing, button hierarchy, dialog behavior, and focus states.
- All controls must be keyboard accessible with visible focus.
- Dialogs must trap focus, close predictably, and announce their purpose.
- Search, filtering, and item selection should preserve context.
- Reveal/copy actions must be explicit, accessible, and visually distinct.
- Settings pages must group related controls and explain security implications.
- Navigation should distinguish Personal Vault, Secrets Manager, Admin Console, and Settings as separate product areas when those areas are implemented.
- Responsive layouts must work at narrow widths without hiding essential actions.

## Reference and originality

Study reference products for:
- Item taxonomy and editing patterns.
- Search and navigation behavior.
- Security settings grouping.
- Browser extension constraints.
- Admin and shared-vault workflows.
- Accessibility and keyboard interaction.

Do not copy proprietary logos, illustrations, screenshots, text, or unique brand treatments. Use original MasterKey icons and illustrations. Do not hotlink another product's assets.

## Acceptance checklist

- Body text is comfortably readable at 100% zoom.
- No critical label depends on tiny all-caps text.
- Keyboard focus is visible and consistent.
- Every control has a clear accessible name.
- Empty, loading, error, and success states have useful human copy.
- Dark and light themes maintain contrast.
- Core screens remain usable offline.
- Visual design never implies a security feature that has not been implemented.
