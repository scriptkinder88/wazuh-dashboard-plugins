import './styles.scss';
import { WazuhCustomTabsPlugin } from './plugin';

export function plugin() {
  return new WazuhCustomTabsPlugin();
}
