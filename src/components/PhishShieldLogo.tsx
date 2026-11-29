export function PhishShieldLogo({ className = 'w-7 h-7' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M18 2.5L5.5 7.5V16.8C5.5 24.9 10.8 31.8 18 33.8C25.2 31.8 30.5 24.9 30.5 16.8V7.5L18 2.5Z"
        className="fill-blue-600/15 stroke-blue-600 dark:fill-cyan-400/10 dark:stroke-cyan-400"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path
        d="M18 7.5L10 10.7V16.6C10 22.1 13.4 26.8 18 28.4C22.6 26.8 26 22.1 26 16.6V10.7L18 7.5Z"
        className="stroke-blue-500/60 dark:stroke-blue-400/70"
        strokeWidth="1.25"
        strokeLinejoin="round"
      />
      <path
        d="M14 17.5L16.8 20.3L22.5 14.5"
        className="stroke-blue-600 dark:stroke-cyan-300"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
