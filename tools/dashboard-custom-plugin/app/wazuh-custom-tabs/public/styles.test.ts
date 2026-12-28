import fs from 'fs';
import path from 'path';

const scss = fs.readFileSync(path.join(__dirname, 'styles.scss'), 'utf8').replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');

const rule = (selector: string) => {
  const start = scss.indexOf(`.${selector} {`);
  return start < 0 ? '' : scss.slice(start, scss.indexOf('}', start));
};

describe('app styles', () => {
  it('keeps the title rule of the SCA dashboard cards, as the customised plugin had it', () => {
    const body = rule('sca-module-card-visualization-title');
    for (const line of ['margin: 0', 'padding: 4px 8px 0', 'line-height: 1.35', 'white-space: normal', 'overflow-wrap: anywhere', 'word-break: break-word']) {
      expect(body).toContain(line);
    }
  });

  it('wraps long texts of the app', () => {
    const body = rule('wazuhCustomTabs__wrap');
    expect(body).toContain('white-space: normal');
    expect(body).toContain('overflow-wrap: anywhere');
  });

  it('sets no colour, so the pages follow the light and dark theme of the dashboard', () => {
    expect(scss).not.toMatch(/(^|[\s;{])(color|background(-color)?|border(-color)?)\s*:/);
    expect(scss).not.toMatch(/#[0-9a-fA-F]{3,8}\b|rgba?\(/);
  });
});
