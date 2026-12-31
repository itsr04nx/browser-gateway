/**
 * Markup fragments are verbatim from templates/*.html so the rendered
 * DOM/look is identical. Migrate fragments to JSX components one view
 * at a time behind the content tests in tests/content.test.mjs.
 */
export default function App({ fragmentHtml }: { fragmentHtml: string }) {
  return <div style={{ display: 'contents' }} dangerouslySetInnerHTML={{ __html: fragmentHtml }} />;
}
