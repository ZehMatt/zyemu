#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <utility>

namespace zyemu::detail
{
    inline std::uint64_t mix_hash(std::uint64_t x)
    {
        x ^= x >> 30;
        x *= 0xbf58476d1ce4e5b9ull;
        x ^= x >> 27;
        x *= 0x94d049bb133111ebull;
        x ^= x >> 31;
        return x;
    }

    template<typename K> struct DefaultHash
    {
        std::size_t operator()(const K& key) const
        {
            return static_cast<std::size_t>(mix_hash(static_cast<std::uint64_t>(key)));
        }
    };
} // namespace zyemu::detail

namespace zyemu
{
    template<typename K, typename V, typename Hash = detail::DefaultHash<K>> struct HashMap
    {
        using key_type = K;
        using mapped_type = V;

        static constexpr std::size_t kInitialCapacity = 16;
        static constexpr std::size_t kLoadNumerator = 7;
        static constexpr std::size_t kLoadDenominator = 10;

        static constexpr std::uint8_t kEmpty = 0;
        static constexpr std::uint8_t kOccupied = 1;
        static constexpr std::uint8_t kDeleted = 2;

        struct Slot
        {
            K key;
            V value;
        };

        Slot* slots;
        std::uint8_t* states;
        std::size_t cap;
        std::size_t count;
        std::size_t used;
        Slot* spare_slots;
        std::uint8_t* spare_states;
        std::size_t spare_cap;

        HashMap()
            : slots(nullptr)
            , states(nullptr)
            , cap(0)
            , count(0)
            , used(0)
            , spare_slots(nullptr)
            , spare_states(nullptr)
            , spare_cap(0)
        {
        }

        HashMap(const HashMap&) = delete;
        HashMap& operator=(const HashMap&) = delete;

        HashMap(HashMap&& other) noexcept
            : slots(other.slots)
            , states(other.states)
            , cap(other.cap)
            , count(other.count)
            , used(other.used)
            , spare_slots(other.spare_slots)
            , spare_states(other.spare_states)
            , spare_cap(other.spare_cap)
        {
            other.slots = nullptr;
            other.states = nullptr;
            other.cap = 0;
            other.count = 0;
            other.used = 0;
            other.spare_slots = nullptr;
            other.spare_states = nullptr;
            other.spare_cap = 0;
        }

        HashMap& operator=(HashMap&& other) noexcept
        {
            if (this != &other)
            {
                destroy();
                slots = other.slots;
                states = other.states;
                cap = other.cap;
                count = other.count;
                used = other.used;
                spare_slots = other.spare_slots;
                spare_states = other.spare_states;
                spare_cap = other.spare_cap;
                other.slots = nullptr;
                other.states = nullptr;
                other.cap = 0;
                other.count = 0;
                other.used = 0;
                other.spare_slots = nullptr;
                other.spare_states = nullptr;
                other.spare_cap = 0;
            }
            return *this;
        }

        ~HashMap()
        {
            destroy();
        }

        std::size_t size() const
        {
            return count;
        }

        bool empty() const
        {
            return count == 0;
        }

        static std::size_t hash_key(const K& key)
        {
            return Hash{}(key);
        }

        V* find(const K& key)
        {
            if (cap == 0)
            {
                return nullptr;
            }
            std::size_t mask = cap - 1;
            std::size_t i = hash_key(key) & mask;
            for (std::size_t probe = 0; probe < cap; ++probe)
            {
                std::uint8_t s = states[i];
                if (s == kEmpty)
                {
                    return nullptr;
                }
                if (s == kOccupied && slots[i].key == key)
                {
                    return &slots[i].value;
                }
                i = (i + 1) & mask;
            }
            return nullptr;
        }

        const V* find(const K& key) const
        {
            return const_cast<HashMap*>(this)->find(key);
        }

        bool contains(const K& key) const
        {
            return find(key) != nullptr;
        }

        V* insert(const K& key, V value)
        {
            ensure_capacity();
            std::size_t mask = cap - 1;
            std::size_t i = hash_key(key) & mask;
            std::size_t tomb = cap;
            for (std::size_t probe = 0; probe < cap; ++probe)
            {
                std::uint8_t s = states[i];
                if (s == kEmpty)
                {
                    std::size_t target = tomb != cap ? tomb : i;
                    place(target, key, std::move(value));
                    if (tomb == cap)
                    {
                        ++used;
                    }
                    ++count;
                    return &slots[target].value;
                }
                if (s == kDeleted)
                {
                    if (tomb == cap)
                    {
                        tomb = i;
                    }
                }
                else if (slots[i].key == key)
                {
                    slots[i].value = std::move(value);
                    return &slots[i].value;
                }
                i = (i + 1) & mask;
            }
            place(tomb, key, std::move(value));
            ++count;
            return &slots[tomb].value;
        }

        V& operator[](const K& key)
        {
            V* existing = find(key);
            if (existing != nullptr)
            {
                return *existing;
            }
            return *insert(key, V());
        }

        bool remove(const K& key)
        {
            if (cap == 0)
            {
                return false;
            }
            std::size_t mask = cap - 1;
            std::size_t i = hash_key(key) & mask;
            for (std::size_t probe = 0; probe < cap; ++probe)
            {
                std::uint8_t s = states[i];
                if (s == kEmpty)
                {
                    return false;
                }
                if (s == kOccupied && slots[i].key == key)
                {
                    std::destroy_at(&slots[i]);
                    states[i] = kDeleted;
                    --count;
                    return true;
                }
                i = (i + 1) & mask;
            }
            return false;
        }

        void clear()
        {
            for (std::size_t i = 0; i < cap; ++i)
            {
                if (states[i] == kOccupied)
                {
                    std::destroy_at(&slots[i]);
                }
                states[i] = kEmpty;
            }
            count = 0;
            used = 0;
        }

        struct Iterator
        {
            HashMap* map;
            std::size_t index;

            void seek()
            {
                while (index < map->cap && map->states[index] != kOccupied)
                {
                    ++index;
                }
            }

            Slot& operator*() const
            {
                return map->slots[index];
            }

            Slot* operator->() const
            {
                return &map->slots[index];
            }

            Iterator& operator++()
            {
                ++index;
                seek();
                return *this;
            }

            bool operator!=(const Iterator& other) const
            {
                return index != other.index;
            }

            bool operator==(const Iterator& other) const
            {
                return index == other.index;
            }
        };

        Iterator begin()
        {
            Iterator it{ this, 0 };
            it.seek();
            return it;
        }

        Iterator end()
        {
            return Iterator{ this, cap };
        }

        void place(std::size_t i, const K& key, V&& value)
        {
            std::construct_at(&slots[i], key, std::move(value));
            states[i] = kOccupied;
        }

        void insert_raw(const K& key, V&& value)
        {
            std::size_t mask = cap - 1;
            std::size_t i = hash_key(key) & mask;
            while (states[i] != kEmpty)
            {
                i = (i + 1) & mask;
            }
            place(i, key, std::move(value));
            ++count;
            ++used;
        }

        void ensure_capacity()
        {
            if (cap == 0)
            {
                rehash(kInitialCapacity);
                return;
            }
            if ((used + 1) * kLoadDenominator >= cap * kLoadNumerator)
            {
                std::size_t new_cap = cap;
                if ((count + 1) * kLoadDenominator >= cap * kLoadNumerator)
                {
                    new_cap = cap * 2;
                }
                rehash(new_cap);
            }
        }

        static void* alloc_bytes(std::size_t size, std::size_t alignment)
        {
            return ::operator new(size, std::align_val_t{ alignment });
        }

        static void free_bytes(void* ptr, std::size_t alignment)
        {
            ::operator delete(ptr, std::align_val_t{ alignment });
        }

        void rehash(std::size_t new_cap)
        {
            Slot* old_slots = slots;
            std::uint8_t* old_states = states;
            std::size_t old_cap = cap;

            if (spare_cap == new_cap)
            {
                slots = spare_slots;
                states = spare_states;
                spare_slots = nullptr;
                spare_states = nullptr;
                spare_cap = 0;
            }
            else
            {
                slots = static_cast<Slot*>(alloc_bytes(new_cap * sizeof(Slot), alignof(Slot)));
                states = static_cast<std::uint8_t*>(alloc_bytes(new_cap * sizeof(std::uint8_t), alignof(std::uint8_t)));
            }
            for (std::size_t i = 0; i < new_cap; ++i)
            {
                states[i] = kEmpty;
            }
            cap = new_cap;
            count = 0;
            used = 0;

            for (std::size_t i = 0; i < old_cap; ++i)
            {
                if (old_states[i] == kOccupied)
                {
                    insert_raw(old_slots[i].key, std::move(old_slots[i].value));
                    std::destroy_at(&old_slots[i]);
                }
            }

            if (old_slots != nullptr)
            {
                release_spare();
                spare_slots = old_slots;
                spare_states = old_states;
                spare_cap = old_cap;
            }
        }

        void release_spare()
        {
            if (spare_slots != nullptr)
            {
                free_bytes(spare_slots, alignof(Slot));
                free_bytes(spare_states, alignof(std::uint8_t));
                spare_slots = nullptr;
                spare_states = nullptr;
                spare_cap = 0;
            }
        }

        void destroy()
        {
            if (cap != 0)
            {
                for (std::size_t i = 0; i < cap; ++i)
                {
                    if (states[i] == kOccupied)
                    {
                        std::destroy_at(&slots[i]);
                    }
                }
            }
            if (slots != nullptr)
            {
                free_bytes(slots, alignof(Slot));
            }
            if (states != nullptr)
            {
                free_bytes(states, alignof(std::uint8_t));
            }
            slots = nullptr;
            states = nullptr;
            cap = 0;
            count = 0;
            used = 0;
            release_spare();
        }
    };
} // namespace zyemu
