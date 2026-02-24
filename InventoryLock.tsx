
import React from 'react';
import { SecurityConfig } from './types';
import SecurityLock from './SecurityLock';

const InventoryLock: React.FC<{ onUnlockSuccess: () => void, securityConfig?: SecurityConfig, setSecurityConfig?: React.Dispatch<React.SetStateAction<SecurityConfig>> }> = ({ onUnlockSuccess, securityConfig, setSecurityConfig }) => {
    return (
        <SecurityLock
            title="المخازن مقفلة"
            storageKey="inventoryPassword"
            onUnlockSuccess={onUnlockSuccess}
            securityConfig={securityConfig}
            setSecurityConfig={setSecurityConfig}
        />
    );
};

export default InventoryLock;
