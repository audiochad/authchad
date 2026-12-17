const VARIANTS = {
  info: { className: 'info', label: 'INFO', symbol: 'i' },
  note: { className: 'info', label: 'INFO', symbol: 'i' },
  tip: { className: 'tip', label: 'TIP', symbol: '*' },
  warning: { className: 'warning', label: 'WARNING', symbol: '!' },
  caution: { className: 'warning', label: 'WARNING', symbol: '!' },
  critical: { className: 'critical', label: 'CRITICAL', symbol: '!!' },
  danger: { className: 'critical', label: 'CRITICAL', symbol: '!!' },
  question: { className: 'question', label: 'QUESTION', symbol: '?' },
  example: { className: 'example', label: 'EXAMPLE', symbol: '>' },
};

function el(tagName, properties, children = []) {
  return {
    type: 'paragraph',
    data: { hName: tagName, hProperties: properties },
    children,
  };
}

export default function satteriAdmonitions() {
  return {
    name: 'authchad-admonitions',
    containerDirective(node, ctx) {
      const spec = VARIANTS[node.name];
      if (!spec) return;

      const children = [...node.children];
      let titleText = spec.label;
      let titleChildren = [{ type: 'text', value: spec.label }];

      const first = children[0];
      if (first?.type === 'paragraph' && first.data?.directiveLabel && first.children.length > 0) {
        titleChildren = first.children;
        titleText = ctx.textContent(first);
        children.shift();
      }

      const headChildren = [
        el('span', { class: 'ac-admonition__badge' }, [{ type: 'text', value: spec.symbol }]),
        el('span', { class: 'ac-admonition__label' }, [{ type: 'text', value: spec.label }]),
      ];

      if (titleText.toUpperCase() !== spec.label) {
        headChildren.push(
          el('span', { class: 'ac-admonition__sep' }, [{ type: 'text', value: '/' }]),
          el('span', { class: 'ac-admonition__title' }, titleChildren)
        );
      }

      return el(
        'aside',
        {
          class: `ac-admonition ac-admonition--${spec.className}`,
          'aria-label': titleText.toUpperCase() === spec.label ? spec.label : `${spec.label}: ${titleText}`,
        },
        [
          el('div', { class: 'ac-admonition__head', 'aria-hidden': 'true' }, headChildren),
          el('div', { class: 'ac-admonition__body' }, children),
        ]
      );
    },
  };
}
