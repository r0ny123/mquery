// Wraps loads so that only the answer to the latest one is used: an
// answer that arrives after a newer load started gives undefined.
export const latestOnly = () => {
    let seq = 0;
    return async (load) => {
        const mine = ++seq;
        const value = await load();
        return mine === seq ? value : undefined;
    };
};
