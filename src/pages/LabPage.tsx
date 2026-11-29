import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Package,
  Play,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShoppingBag,
  ShoppingCart,
  Trash2,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../lib/api';

interface ProductItem {
  id: string;
  sku: string;
  name: string;
  category: string;
  price: number;
  stock: number;
  image: string | null;
  tagline: string;
  description: string;
  specs: string[];
}

interface SyntheticOrder {
  orderId: string;
  ownerId: string;
  customerName: string;
  items: Array<{ productId: string; name: string; qty: number; unitPrice: number }>;
  total: number;
  status: string;
  createdAt: string;
}

interface VulnerabilityModule {
  id: string;
  title: string;
  owaspRef: string;
  severity: string;
  description: string;
  impact: string;
  samplePayload: string;
  vulnerableSnippet: string;
  securedSnippet: string;
  mitigation: string;
  fixExplanation: string;
}

interface LabProgressItem {
  vulnerabilityId: string;
  identified: boolean;
  mitigated: boolean;
  verificationPassed: boolean;
}

interface LabProgressSummary {
  totalModules: number;
  identifiedCount: number;
  mitigatedCount: number;
  verifiedCount: number;
  securityImprovementScore: number;
}

export function LabPage() {
  const { user, refreshNotificationsCount } = useAuth();
  const [activeTab, setActiveTab] = useState<'storefront' | 'lab-control'>('storefront');
  const [products, setProducts] = useState<ProductItem[]>([]);
  const [orders, setOrders] = useState<SyntheticOrder[]>([]);
  const [vulns, setVulns] = useState<VulnerabilityModule[]>([]);
  const [progressMap, setProgressMap] = useState<Record<string, LabProgressItem>>({});
  const [summary, setSummary] = useState<LabProgressSummary>({
    totalModules: 7,
    identifiedCount: 0,
    mitigatedCount: 0,
    verifiedCount: 0,
    securityImprovementScore: 0,
  });

  // Storefront state
  const [storeSearch, setStoreSearch] = useState('');
  const [selectedProduct, setSelectedProduct] = useState<ProductItem | null>(null);
  const [cart, setCart] = useState<Array<{ product: ProductItem; qty: number }>>([]);
  const [cartOpen, setCartOpen] = useState(false);
  const [storeSection, setStoreSection] = useState<'catalog' | 'orders' | 'store-admin'>('catalog');
  const [customerName, setCustomerName] = useState('Jordan Hayes (Synthetic)');
  const [shippingAddress, setShippingAddress] = useState('742 Evergreen Way, Demo City');
  const [checkoutBusy, setCheckoutBusy] = useState(false);
  const [checkoutMessage, setCheckoutMessage] = useState<string | null>(null);

  // Security Lab state
  const [selectedVulnId, setSelectedVulnId] = useState('xss');
  const [simMode, setSimMode] = useState<'vulnerable' | 'secured'>('vulnerable');
  const [payload, setPayload] = useState('');
  const [simRunning, setSimRunning] = useState(false);
  const [simResult, setSimResult] = useState<{
    exploited: boolean;
    verificationPassed: boolean;
    output: string;
    assertions: Array<{ name: string; passed: boolean; detail: string }>;
  } | null>(null);

  const loadLabData = useCallback(async () => {
    try {
      const data = await apiFetch<{
        products: ProductItem[];
        syntheticOrders: SyntheticOrder[];
        vulnerabilities: VulnerabilityModule[];
      }>('/api/lab/catalog');
      setProducts(data.products);
      let combinedOrders = data.syntheticOrders;
      setVulns(data.vulnerabilities);
      if (data.vulnerabilities.length > 0 && !payload) {
        setPayload(data.vulnerabilities[0].samplePayload);
      }
      if (user) {
        const [prog, savedOrdersRes] = await Promise.all([
          apiFetch<{
            progress: LabProgressItem[];
            summary: LabProgressSummary;
          }>('/api/lab/progress'),
          apiFetch<{ orders: SyntheticOrder[] }>('/api/lab/orders').catch(() => ({ orders: [] })),
        ]);
        const seen = new Set(savedOrdersRes.orders.map((o) => o.orderId));
        combinedOrders = [
          ...savedOrdersRes.orders,
          ...data.syntheticOrders.filter((o) => !seen.has(o.orderId)),
        ];
        const map: Record<string, LabProgressItem> = {};
        for (const p of prog.progress) map[p.vulnerabilityId] = p;
        setProgressMap(map);
        setSummary(prog.summary);
      }
      setOrders(combinedOrders);
    } catch {
      // Ignore silent boot load error
    }
  }, [user, payload]);

  useEffect(() => {
    loadLabData();
  }, [loadLabData]);

  const activeVuln = vulns.find((v) => v.id === selectedVulnId) || vulns[0];

  const handleSelectVuln = (v: VulnerabilityModule) => {
    setSelectedVulnId(v.id);
    setPayload(v.samplePayload);
    setSimResult(null);
  };

  const handleRunSim = async () => {
    if (!activeVuln) return;
    setSimRunning(true);
    try {
      const res = await apiFetch<{
        exploited: boolean;
        verificationPassed: boolean;
        output: string;
        assertions: Array<{ name: string; passed: boolean; detail: string }>;
      }>('/api/lab/simulate', {
        method: 'POST',
        body: JSON.stringify({
          vulnerabilityId: activeVuln.id,
          mode: simMode,
          payload,
        }),
      });
      setSimResult(res);
      if (user) {
        const prog = await apiFetch<{
          progress: LabProgressItem[];
          summary: LabProgressSummary;
        }>('/api/lab/progress');
        const map: Record<string, LabProgressItem> = {};
        for (const p of prog.progress) map[p.vulnerabilityId] = p;
        setProgressMap(map);
        setSummary(prog.summary);
        await refreshNotificationsCount();
      }
    } finally {
      setSimRunning(false);
    }
  };

  const addToCart = (product: ProductItem) => {
    setCart((prev) => {
      const found = prev.find((i) => i.product.id === product.id);
      if (found) {
        return prev.map((i) => (i.product.id === product.id ? { ...i, qty: i.qty + 1 } : i));
      }
      return [...prev, { product, qty: 1 }];
    });
    setCartOpen(true);
  };

  const handleSimulatedCheckout = async (e: React.FormEvent) => {
    e.preventDefault();
    if (cart.length === 0) return;
    setCheckoutBusy(true);
    setCheckoutMessage(null);
    try {
      const res = await apiFetch<{ order: SyntheticOrder }>('/api/lab/checkout', {
        method: 'POST',
        body: JSON.stringify({
          items: cart.map((i) => ({ productId: i.product.id, qty: i.qty })),
          customerName,
          shippingAddress,
        }),
      });
      setOrders((prev) => [res.order, ...prev]);
      setCart([]);
      setCheckoutMessage(`Order ${res.order.orderId} confirmed (Simulated Payment $${res.order.total}).`);
    } catch (err) {
      setCheckoutMessage((err as Error).message);
    } finally {
      setCheckoutBusy(false);
    }
  };

  const filteredProducts = products.filter(
    (p) =>
      p.name.toLowerCase().includes(storeSearch.toLowerCase()) ||
      p.category.toLowerCase().includes(storeSearch.toLowerCase())
  );

  const cartSubtotal = cart.reduce((s, i) => s + i.product.price * i.qty, 0);
  const cartCount = cart.reduce((s, i) => s + i.qty, 0);

  return (
    <div className="space-y-6">
      {/* Mode Switcher Banner */}
      <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="text-xs font-medium text-blue-600 dark:text-cyan-400">
            Isolated Local Sandbox · Synthetic Data Only
          </div>
          <h2 className="font-display text-lg font-bold">
            ShieldMart E-Commerce & Security Lab
          </h2>
        </div>

        <div className="inline-flex p-1 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] self-start">
          <button
            onClick={() => setActiveTab('storefront')}
            className={`px-3.5 py-1.5 rounded text-xs font-semibold transition-colors inline-flex items-center gap-1.5 whitespace-nowrap ${
              activeTab === 'storefront'
                ? 'bg-slate-900 text-white dark:bg-blue-600'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            <ShoppingBag className="w-3.5 h-3.5" />
            ShieldMart Storefront
          </button>
          <button
            onClick={() => setActiveTab('lab-control')}
            className={`px-3.5 py-1.5 rounded text-xs font-semibold transition-colors inline-flex items-center gap-1.5 whitespace-nowrap ${
              activeTab === 'lab-control'
                ? 'bg-slate-900 text-white dark:bg-blue-600'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            Security Lab Control ({summary.verifiedCount}/{summary.totalModules})
          </button>
        </div>
      </div>

      {/* ================================================================= */}
      {/* TAB 1: SHIELDMART REALISTIC MODERN E-COMMERCE STOREFRONT          */}
      {/* ================================================================= */}
      {activeTab === 'storefront' && (
        <div className="space-y-8">
          {/* Storefront Header Bar */}
          <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-6">
              <span className="font-display text-base font-bold tracking-tight">ShieldMart</span>
              <div className="flex items-center gap-4 text-xs font-medium">
                <button
                  onClick={() => setStoreSection('catalog')}
                  className={
                    storeSection === 'catalog'
                      ? 'text-blue-600 dark:text-cyan-400 font-semibold'
                      : 'text-slate-600 dark:text-slate-400'
                  }
                >
                  Catalogue
                </button>
                <button
                  onClick={() => setStoreSection('orders')}
                  className={
                    storeSection === 'orders'
                      ? 'text-blue-600 dark:text-cyan-400 font-semibold'
                      : 'text-slate-600 dark:text-slate-400'
                  }
                >
                  Orders ({orders.length})
                </button>
                <button
                  onClick={() => setStoreSection('store-admin')}
                  className={
                    storeSection === 'store-admin'
                      ? 'text-blue-600 dark:text-cyan-400 font-semibold'
                      : 'text-slate-600 dark:text-slate-400'
                  }
                >
                  Store Inventory
                </button>
              </div>
            </div>

            <div className="flex items-center gap-3">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={storeSearch}
                  onChange={(e) => setStoreSearch(e.target.value)}
                  placeholder="Search hardware..."
                  className="pl-8 pr-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] text-xs w-48"
                />
              </div>
              <button
                onClick={() => setCartOpen(true)}
                className="px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-semibold inline-flex items-center gap-1.5"
              >
                <ShoppingCart className="w-3.5 h-3.5" />
                Bag ({cartCount})
              </button>
            </div>
          </div>

          {storeSection === 'catalog' && (
            <>
              {/* Editorial Storefront Hero */}
              <div className="grid lg:grid-cols-12 rounded-lg overflow-hidden border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
                <div className="lg:col-span-5 p-8 flex flex-col justify-center space-y-4">
                  <div className="text-xs uppercase tracking-widest text-slate-500">
                    Precision Security Hardware
                  </div>
                  <h3 className="font-display text-2xl sm:text-3xl font-bold tracking-tight">
                    Tactile tools for private, resilient computing.
                  </h3>
                  <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                    Simulated storefront populated exclusively with synthetic inventory and test
                    checkout records for application security training.
                  </p>
                </div>
                <div className="lg:col-span-7 aspect-[16/9] lg:aspect-auto bg-slate-900">
                  <img
                    src="/src/assets/images/shieldmart_hero_desk_1795843969306.jpg"
                    alt="ShieldMart precision security hardware collection"
                    referrerPolicy="no-referrer"
                    className="w-full h-full object-cover"
                  />
                </div>
              </div>

              {/* 3-Column Product Grid */}
              <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-6">
                {filteredProducts.map((product) => (
                  <div
                    key={product.id}
                    className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden flex flex-col transition-transform duration-150 hover:-translate-y-0.5"
                  >
                    <div
                      onClick={() => setSelectedProduct(product)}
                      className="aspect-[4/3] bg-slate-100 dark:bg-[#0B0F17] cursor-pointer overflow-hidden flex items-center justify-center"
                    >
                      {product.image ? (
                        <img
                          src={product.image}
                          alt={product.name}
                          referrerPolicy="no-referrer"
                          className="w-full h-full object-cover"
                        />
                      ) : (
                        <div className="p-6 text-center space-y-2">
                          <Package className="w-9 h-9 mx-auto text-slate-400" />
                          <div className="font-mono text-xs text-slate-500">{product.sku}</div>
                        </div>
                      )}
                    </div>
                    <div className="p-5 flex-1 flex flex-col justify-between space-y-4">
                      <div>
                        <div className="text-[11px] uppercase tracking-wider text-slate-500">
                          {product.category}
                        </div>
                        <button
                          onClick={() => setSelectedProduct(product)}
                          className="mt-1 font-display text-base font-semibold text-left hover:text-blue-600 dark:hover:text-cyan-400"
                        >
                          {product.name}
                        </button>
                        <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                          {product.tagline}
                        </p>
                      </div>
                      <div className="flex items-center justify-between pt-2 border-t border-slate-100 dark:border-slate-800">
                        <span className="font-mono text-sm font-semibold tabular-nums">
                          ${product.price}.00
                        </span>
                        <button
                          onClick={() => addToCart(product)}
                          className="px-3 py-1.5 rounded-md bg-slate-900 dark:bg-blue-600 hover:opacity-90 text-white text-xs font-semibold inline-flex items-center gap-1"
                        >
                          <Plus className="w-3.5 h-3.5" />
                          Add to Bag
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}

          {storeSection === 'orders' && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
                <h3 className="font-display text-sm font-semibold">
                  Synthetic Order History
                </h3>
              </div>
              <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                {orders.map((ord) => (
                  <div key={ord.orderId} className="p-4 flex flex-wrap items-center justify-between gap-4">
                    <div>
                      <div className="font-mono font-semibold">{ord.orderId}</div>
                      <div className="text-slate-500 mt-0.5">{ord.customerName}</div>
                    </div>
                    <div className="text-slate-600 dark:text-slate-300">
                      {ord.items.map((i) => `${i.qty}× ${i.name}`).join(', ')}
                    </div>
                    <div className="text-right">
                      <div className="font-mono font-semibold tabular-nums">${ord.total}.00</div>
                      <div className="text-emerald-600 dark:text-emerald-400">{ord.status}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {storeSection === 'store-admin' && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex justify-between">
                <h3 className="font-display text-sm font-semibold">ShieldMart Store Admin Inventory</h3>
                <span className="text-xs text-slate-500">Synthetic Catalog</span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 px-4">SKU</th>
                      <th className="py-2.5 px-4">Product</th>
                      <th className="py-2.5 px-4 text-right">Stock</th>
                      <th className="py-2.5 px-4 text-right">Price</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono tabular-nums">
                    {products.map((p) => (
                      <tr key={p.id}>
                        <td className="py-2.5 px-4">{p.sku}</td>
                        <td className="py-2.5 px-4 font-sans">{p.name}</td>
                        <td className="py-2.5 px-4 text-right">{p.stock}</td>
                        <td className="py-2.5 px-4 text-right">${p.price}.00</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* PDP Modal */}
          {selectedProduct && (
            <div className="fixed inset-0 z-50 bg-black/55 flex items-center justify-center p-4">
              <div className="max-w-lg w-full rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 space-y-4">
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <div className="text-xs text-slate-500">{selectedProduct.category}</div>
                    <h3 className="font-display text-lg font-bold">{selectedProduct.name}</h3>
                  </div>
                  <button onClick={() => setSelectedProduct(null)} className="p-1 text-slate-400">
                    <X className="w-4 h-4" />
                  </button>
                </div>
                <p className="text-sm text-slate-600 dark:text-slate-300">
                  {selectedProduct.description}
                </p>
                <ul className="text-xs text-slate-500 space-y-1">
                  {selectedProduct.specs.map((s) => (
                    <li key={s}>• {s}</li>
                  ))}
                </ul>
                <div className="flex items-center justify-between pt-3 border-t border-slate-200 dark:border-slate-800">
                  <span className="font-mono text-lg font-bold tabular-nums">
                    ${selectedProduct.price}.00
                  </span>
                  <button
                    onClick={() => {
                      addToCart(selectedProduct);
                      setSelectedProduct(null);
                    }}
                    className="px-4 py-2 rounded-md bg-blue-600 text-white text-xs font-semibold"
                  >
                    Add to Bag
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Cart & Simulated Checkout Drawer */}
          {cartOpen && (
            <div className="fixed inset-0 z-50 flex justify-end">
              <div className="fixed inset-0 bg-black/50" onClick={() => setCartOpen(false)} />
              <div className="relative z-10 w-full max-w-md bg-white dark:bg-[#111827] border-l border-slate-200 dark:border-slate-800 p-6 flex flex-col justify-between overflow-y-auto">
                <div className="space-y-4">
                  <div className="flex items-center justify-between">
                    <h3 className="font-display text-base font-bold">Shopping Bag (Simulated)</h3>
                    <button onClick={() => setCartOpen(false)} className="p-1 text-slate-400">
                      <X className="w-4 h-4" />
                    </button>
                  </div>

                  {checkoutMessage && (
                    <div className="p-3 rounded-md border border-emerald-300 bg-emerald-50 dark:bg-emerald-950/30 text-xs text-emerald-700 dark:text-emerald-300">
                      {checkoutMessage}
                    </div>
                  )}

                  {cart.length === 0 ? (
                    <p className="text-xs text-slate-500 py-8 text-center">Your bag is empty.</p>
                  ) : (
                    <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                      {cart.map((item) => (
                        <div key={item.product.id} className="py-3 flex items-center justify-between gap-3">
                          <div>
                            <div className="font-semibold">{item.product.name}</div>
                            <div className="font-mono text-slate-500">
                              {item.qty} × ${item.product.price}.00
                            </div>
                          </div>
                          <button
                            onClick={() =>
                              setCart((prev) => prev.filter((i) => i.product.id !== item.product.id))
                            }
                            className="text-slate-400 hover:text-red-500"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {cart.length > 0 && (
                  <form onSubmit={handleSimulatedCheckout} className="space-y-3 pt-4 border-t border-slate-200 dark:border-slate-800">
                    <div className="flex justify-between text-sm font-semibold">
                      <span>Subtotal (Server-Verified)</span>
                      <span className="font-mono tabular-nums">${cartSubtotal}.00</span>
                    </div>
                    <input
                      type="text"
                      required
                      value={customerName}
                      onChange={(e) => setCustomerName(e.target.value)}
                      placeholder="Synthetic Customer Name"
                      className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] text-xs"
                    />
                    <input
                      type="text"
                      required
                      value={shippingAddress}
                      onChange={(e) => setShippingAddress(e.target.value)}
                      placeholder="Synthetic Address"
                      className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] text-xs"
                    />
                    <button
                      type="submit"
                      disabled={checkoutBusy}
                      className="w-full py-2.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold"
                    >
                      {checkoutBusy ? 'Processing...' : 'Complete Simulated Checkout'}
                    </button>
                  </form>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB 2: SECURITY LAB CONTROL CENTRE (7 VULNERABILITY MODULES)      */}
      {/* ================================================================= */}
      {activeTab === 'lab-control' && activeVuln && (
        <div className="space-y-6">
          {/* Lab Scorecards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
              <div className="text-xs text-slate-500">Vulnerabilities Identified</div>
              <div className="mt-1 font-mono text-2xl font-bold tabular-nums">
                {summary.identifiedCount}/{summary.totalModules}
              </div>
            </div>
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
              <div className="text-xs text-slate-500">Mitigations Verified</div>
              <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-emerald-600 dark:text-emerald-400">
                {summary.verifiedCount}/{summary.totalModules}
              </div>
            </div>
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
              <div className="text-xs text-slate-500">Security Improvement Score</div>
              <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-blue-600 dark:text-cyan-400">
                {summary.securityImprovementScore}%
              </div>
            </div>
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
              <div className="text-xs text-slate-500">Environment Isolation</div>
              <div className="mt-1 text-sm font-semibold text-emerald-600 dark:text-emerald-400">
                Sandboxed Local Only
              </div>
            </div>
          </div>

          <div className="grid lg:grid-cols-12 gap-6">
            {/* Module List */}
            <div className="lg:col-span-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] divide-y divide-slate-100 dark:divide-slate-800">
              {vulns.map((v) => {
                const p = progressMap[v.id];
                const active = v.id === activeVuln.id;
                return (
                  <button
                    key={v.id}
                    onClick={() => handleSelectVuln(v)}
                    className={`w-full text-left p-4 transition-colors flex items-start justify-between gap-3 ${
                      active ? 'bg-blue-600/10 dark:bg-blue-500/15' : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div>
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {v.title}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        {v.owaspRef} · {v.severity}
                      </div>
                    </div>
                    {p?.verificationPassed ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
                    ) : p?.identified ? (
                      <ShieldAlert className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                    ) : null}
                  </button>
                );
              })}
            </div>

            {/* Active Vulnerability Workbench */}
            <div className="lg:col-span-8 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <div className="text-xs text-slate-500">{activeVuln.owaspRef}</div>
                  <h3 className="font-display text-xl font-bold mt-0.5">{activeVuln.title}</h3>
                </div>
                <div className="inline-flex p-1 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17]">
                  <button
                    onClick={() => setSimMode('vulnerable')}
                    className={`px-3 py-1 rounded text-xs font-semibold ${
                      simMode === 'vulnerable'
                        ? 'bg-red-600 text-white'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Vulnerable Mode
                  </button>
                  <button
                    onClick={() => setSimMode('secured')}
                    className={`px-3 py-1 rounded text-xs font-semibold ${
                      simMode === 'secured'
                        ? 'bg-emerald-600 text-white'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Secured Mode
                  </button>
                </div>
              </div>

              <div className="grid sm:grid-cols-2 gap-4 text-xs">
                <div className="p-3.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17]">
                  <div className="font-semibold mb-1">Vulnerability Description</div>
                  <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                    {activeVuln.description}
                  </p>
                </div>
                <div className="p-3.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17]">
                  <div className="font-semibold mb-1">Business & Security Impact</div>
                  <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                    {activeVuln.impact}
                  </p>
                </div>
              </div>

              {/* Vulnerable vs Secured Code Comparison */}
              <div className="grid sm:grid-cols-2 gap-4">
                <div>
                  <div className="text-xs font-semibold text-red-600 dark:text-red-400 mb-1.5">
                    Vulnerable Implementation
                  </div>
                  <pre className="p-3 rounded-md border border-red-200 dark:border-red-900/50 bg-slate-950 text-slate-100 font-mono text-[11px] overflow-x-auto">
                    {activeVuln.vulnerableSnippet}
                  </pre>
                </div>
                <div>
                  <div className="text-xs font-semibold text-emerald-600 dark:text-emerald-400 mb-1.5">
                    Secured Implementation
                  </div>
                  <pre className="p-3 rounded-md border border-emerald-200 dark:border-emerald-900/50 bg-slate-950 text-slate-100 font-mono text-[11px] overflow-x-auto">
                    {activeVuln.securedSnippet}
                  </pre>
                </div>
              </div>

              {/* Controlled Payload Runner */}
              <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] space-y-3">
                <div className="text-xs font-semibold">Controlled Local Demonstration</div>
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    value={payload}
                    onChange={(e) => setPayload(e.target.value)}
                    className="flex-1 px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111827] font-mono text-xs"
                  />
                  <button
                    onClick={handleRunSim}
                    disabled={simRunning}
                    className="px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold inline-flex items-center justify-center gap-1.5 whitespace-nowrap"
                  >
                    <Play className="w-3.5 h-3.5" />
                    {simRunning ? 'Running...' : `Run in ${simMode === 'vulnerable' ? 'Vulnerable' : 'Secured'} Mode`}
                  </button>
                </div>

                {simResult && (
                  <div className="pt-2 space-y-2.5 text-xs">
                    <div
                      className={`p-3 rounded border font-mono ${
                        simResult.exploited
                          ? 'border-red-300 bg-red-50 text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200'
                          : 'border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-200'
                      }`}
                    >
                      {simResult.output}
                    </div>
                    <div className="space-y-1">
                      {simResult.assertions.map((a) => (
                        <div key={a.name} className="flex items-center justify-between gap-2">
                          <span className="text-slate-600 dark:text-slate-300">{a.name}</span>
                          <span
                            className={`font-mono font-semibold ${
                              a.passed ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'
                            }`}
                          >
                            {a.passed ? 'PASS' : 'FAIL'}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <div className="text-xs text-slate-600 dark:text-slate-300 space-y-1">
                <div>
                  <span className="font-semibold">Recommended Mitigation: </span>
                  {activeVuln.mitigation}
                </div>
                <div>
                  <span className="font-semibold">Why the Fix Works: </span>
                  {activeVuln.fixExplanation}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
