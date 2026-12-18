"use client";

export default function Error({ reset }: { reset: () => void }) {
  return <p>Something went wrong. <button onClick={reset}>Try again</button></p>;
}
