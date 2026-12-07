#ifndef QUEUE_HPP
#define QUEUE_HPP

#include <string.h>

// Кольцевой FIFO с семантикой оригинала I7565CPM (BYTE-индексы по модулю 256):
// head — индекс записи, tail — индекс чтения; при переполнении (head догоняет
// tail) вытесняется самый старый элемент — tail сдвигается вслед за head.
// Вместимость полезных элементов N-1: состояние head == tail означает «пусто».
template <typename T, size_t N>
class Queue {
    T data[N];
    size_t head;
    size_t tail;
public:
    Queue() : head(0), tail(0)
    {
        memset(data, 0, sizeof(data));
    }

    void push(T value)
    {
        data[head] = value;
        head++;

        if(head >= N)
        {
            head = 0;
        }

        if(head == tail)
        {
            tail++;

            if(tail >= N)
            {
                tail = 0;
            }
        }
    }

    T pop()                        // вызывать только при !isEmpty()
    {
        T temp = data[tail++];

        if(tail >= N)
        {
            tail = 0;
        }

        return temp;
    }

    bool isEmpty() const
    {
        return tail == head;
    }

    void clear()                   // аналог «tail = head = 0» оригинала
    {
        head = 0;
        tail = 0;
    }

};

#endif // QUEUE_HPP
