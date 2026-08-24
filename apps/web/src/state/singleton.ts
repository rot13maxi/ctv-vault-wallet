// The app-store singleton for the React layer. Created lazily; `init()` is
// called from main.tsx after mount.

import { AppStore } from './store';

export const appStore = new AppStore();
