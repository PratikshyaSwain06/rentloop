/**
 * Initial Rental Marketplace Dataset & Fallback Thumbnail Generator
 * Matches the RentLoop UI/UX design specification.
 */

const RENTAL_ITEMS = [
  {
    id: "item-1",
    title: "Sony A7 IV Camera Kit",
    category: "cameras",
    pricePerDay: 1450,
    deposit: 5000,
    area: "Indiranagar",
    city: "Bengaluru, IN",
    distanceKm: 1.8,
    rating: 4.9,
    reviews: 42,
    verifiedOwner: true,
    ownerName: "Rohan Mehta",
    badge: "Instant Rent",
    description:
      "Full-frame 33MP mirrorless camera paired with Sony FE 24-70mm f/2.8 GM lens, 2 batteries, dual charger, and 128GB CFexpress card. Ideal for weddings, commercial shoots, and travel films.",
    image:
      "https://images.unsplash.com/photo-1516035069371-29a1b244cc32?auto=format&fit=crop&w=800&q=80",
  },
  {
    id: "item-2",
    title: "Royal Enfield Himalayan",
    category: "vehicles",
    pricePerDay: 1200,
    deposit: 3000,
    area: "Koramangala",
    city: "Bengaluru, IN",
    distanceKm: 3.2,
    rating: 4.8,
    reviews: 67,
    verifiedOwner: true,
    ownerName: "Vikram Nair",
    badge: "Instant Rent",
    description:
      "Well-maintained 411cc adventure tourer with dual-channel ABS, phone mount, USB charger, and two ECE-certified helmets included. Ready for weekend highway or trail rides.",
    image:
      "https://images.unsplash.com/photo-1558981403-c5f9899a28bc?auto=format&fit=crop&w=800&q=80",
  },
  {
    id: "item-3",
    title: "Herman Miller Aeron Chair",
    category: "furniture",
    pricePerDay: 450,
    deposit: 2500,
    area: "HSR Layout",
    city: "Bengaluru, IN",
    distanceKm: 2.5,
    rating: 4.9,
    reviews: 31,
    verifiedOwner: true,
    ownerName: "Ananya Rao",
    badge: "Instant Rent",
    description:
      "Size B ergonomic mesh office chair with PostureFit SL lumbar support and fully adjustable 4D armrests. Perfect for remote work sprints or home office setups.",
    image:
      "https://images.unsplash.com/photo-1580480055273-228ff5388ef8?auto=format&fit=crop&w=800&q=80",
  },
  {
    id: "item-4",
    title: "DJI Mavic 3 Pro Drone",
    category: "cameras",
    pricePerDay: 2200,
    deposit: 8000,
    area: "Whitefield",
    city: "Bengaluru, IN",
    distanceKm: 6.4,
    rating: 5.0,
    reviews: 19,
    verifiedOwner: true,
    ownerName: "Kabir Sharma",
    badge: "Instant Rent",
    description:
      "Triple-camera Hasselblad flagship drone with DJI RC Pro controller, 3 intelligent flight batteries (up to 43 min each), ND filter set, and hard-shell carrying case.",
    image:
      "https://images.unsplash.com/photo-1473968512647-3e447244af8f?auto=format&fit=crop&w=800&q=80",
  },
  {
    id: "item-5",
    title: "MacBook Pro M3 Max",
    category: "electronics",
    pricePerDay: 1800,
    deposit: 7500,
    area: "Sadashivanagar",
    city: "Bengaluru, IN",
    distanceKm: 4.1,
    rating: 4.9,
    reviews: 28,
    verifiedOwner: true,
    ownerName: "Siddharth Iyer",
    badge: "Instant Rent",
    description:
      '16" Liquid Retina XDR display, Apple M3 Max chip, 36GB unified memory, 1TB SSD. Pre-configured clean guest profile for video editing, 3D rendering, or dev hackathons.',
    image:
      "https://images.unsplash.com/photo-1517336714731-489689fd1ca8?auto=format&fit=crop&w=800&q=80",
  },
  {
    id: "item-6",
    title: "Bosch Rotary Hammer Drill",
    category: "tools",
    pricePerDay: 350,
    deposit: 1000,
    area: "Jayanagar",
    city: "Bengaluru, IN",
    distanceKm: 3.7,
    rating: 4.7,
    reviews: 54,
    verifiedOwner: false,
    ownerName: "Mahesh Gowda",
    badge: "Available",
    description:
      "Heavy-duty 800W SDS-Plus rotary hammer drill with masonry drill bit set (6mm–16mm), chisel attachment, and depth gauge inside original Bosch carrying case.",
    image:
      "https://images.unsplash.com/photo-1504148455328-c376907d081c?auto=format&fit=crop&w=800&q=80",
  },
  {
    id: "item-7",
    title: "2BHK Furnished Studio",
    category: "properties",
    pricePerDay: 1900,
    deposit: 4000,
    area: "MG Road",
    city: "Bengaluru, IN",
    distanceKm: 2.1,
    rating: 4.8,
    reviews: 23,
    verifiedOwner: true,
    ownerName: "Neha Kulkarni",
    badge: "Instant Rent",
    description:
      "Sunlit, fully furnished modern apartment 4 mins from MG Road Metro. Includes 300 Mbps fiber Wi-Fi, smart TV, full kitchen, AC, and dedicated work desk.",
    image:
      "https://images.unsplash.com/photo-1522708323590-d24dbb6b0267?auto=format&fit=crop&w=800&q=80",
  },
  {
    id: "item-8",
    title: "Trek Mountain Bike",
    category: "sports",
    pricePerDay: 550,
    deposit: 1500,
    area: "Malleshwaram",
    city: "Bengaluru, IN",
    distanceKm: 5.0,
    rating: 4.9,
    reviews: 38,
    verifiedOwner: true,
    ownerName: "Aarav Menon",
    badge: "Available",
    description:
      "Trek Marlin 7 Gen 3 aluminum frame MTB with RockShox suspension fork, hydraulic disc brakes, and Shimano Deore 10-speed drivetrain. Helmet and lock included.",
    image:
      "https://images.unsplash.com/photo-1532298229144-0ec0c57515c7?auto=format&fit=crop&w=800&q=80",
  },
];

/**
 * Generates a clean inline SVG data URI fallback if an image fails to load.
 */
function getFallbackSvgDataUri(title, category) {
  const safeTitle = String(title).replace(/[<>&"]/g, "");
  const svg = `
    <svg xmlns="http://www.w3.org/2000/svg" width="640" height="400" viewBox="0 0 640 400">
      <rect width="640" height="400" fill="#f1f5f9"/>
      <circle cx="320" cy="175" r="46" fill="#e2e8f0"/>
      <text x="320" y="185" text-anchor="middle" font-family="sans-serif" font-size="22" font-weight="700" fill="#0d7a6f">${category.toUpperCase()}</text>
      <text x="320" y="255" text-anchor="middle" font-family="sans-serif" font-size="18" font-weight="600" fill="#334155">${safeTitle}</text>
    </svg>`;
  return `data:image/svg+xml;charset=UTF-8,${encodeURIComponent(svg)}`;
}
